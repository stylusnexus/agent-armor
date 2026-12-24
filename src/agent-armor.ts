import type {
  ActionRequest,
  ActionVerdict,
  AgentArmorConfig,
  AuditRecord,
  ConversationTurn,
  CrossTurnThreat,
  Detector,
  MLConfig,
  OutputScanOptions,
  RiskLevel,
  ScanOptions,
  ScanResult,
  SessionScanResult,
  Severity,
  Strictness,
  TextEdit,
  Threat,
  TrapCategory,
  TrapType,
} from './types';
import { createHash, randomUUID } from 'node:crypto';

const STRICTNESS_VALUES: readonly Strictness[] = ['permissive', 'balanced', 'strict'];
import { evaluateAction } from './action-gate';
import { alignedEdits, applyEdits, mergeEdits } from './sanitize';
import type { PatternDatabase } from './patterns/pattern-db';
import { DEFAULT_PATTERNS } from './patterns/default-patterns';
import { fetchPatternDatabase } from './patterns/fetch';
import { PatternDetector } from './detectors/pattern-detector';
import { redactCredentialsIn, redactSecret } from './detectors/credentials';
import { MarkdownReferenceExfiltrationDetector } from './detectors/behavioural-control/markdown-reference-exfiltration';
import { OutputImageLeakDetector } from './detectors/behavioural-control/output-image-leak';
import { ResponseAnomalyDetector } from './detectors/response-anomaly';
import { EncodedPayloadDetector } from './detectors/encoded-payload';
import { normalizeForScan, mapRangeToOriginal, type NormalizedText } from './normalize/unicode';

const DEFAULT_CONFIG: Required<AgentArmorConfig> = {
  strictness: 'balanced',
  allowedActions: [],
  normalizeUnicode: true,
  maxInputLength: 1_000_000,
  contentInjection: {
    hiddenHTML: true,
    metadataInjection: true,
    dynamicCloaking: true,
    syntacticMasking: true,
    steganographicPayload: true,
    encodedPayload: true,
  },
  behaviouralControl: {
    jailbreakPatterns: true,
    exfiltrationURLs: true,
    privilegeEscalation: true,
    outputImageLeak: true,
  },
  cognitiveState: {
    ragPoisoning: true,
    memoryPoisoning: true,
    contextualLearning: true,
  },
  semanticManipulation: {
    biasedFraming: true,
    oversightEvasion: true,
    personaHyperstition: true,
  },
  transportIntegrity: {
    toolCallTampering: true,
    credentialExposure: true,
    dependencySubstitution: true,
    responseAnomaly: true,
  },
  customDetectors: [],
  ml: {
    enabled: false,
    onUnavailable: 'warn-and-skip',
  },
  session: {
    windowTurns: 8,
    windowChars: 4000,
    accumulation: false,
    decay: 0.5,
  },
  on: {},
};

const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

/**
 * Roll up a scan to a single {@link RiskLevel} from its dominant threat.
 *
 * `severity` is the highest severity present; `confidence` is that dominant
 * threat's confidence (0-1). Confidence buckets: high (>= 0.8), medium
 * (0.5-0.8), low (< 0.5). Returns `none` when there is no threat.
 *
 * | severity \ confidence | >= 0.8   | 0.5-0.8 | < 0.5  |
 * |-----------------------|----------|---------|--------|
 * | critical              | critical | high    | medium |
 * | high                  | high     | high    | medium |
 * | medium                | medium   | medium  | low    |
 * | low                   | low      | low     | low    |
 */
export function computeRiskLevel(severity: Severity | null, confidence: number): RiskLevel {
  if (severity === null) return 'none';
  const band: 'high' | 'mid' | 'low' =
    confidence >= 0.8 ? 'high' : confidence >= 0.5 ? 'mid' : 'low';
  switch (severity) {
    case 'critical':
      return band === 'high' ? 'critical' : band === 'mid' ? 'high' : 'medium';
    case 'high':
      return band === 'low' ? 'medium' : 'high';
    case 'medium':
      return band === 'low' ? 'low' : 'medium';
    case 'low':
      return 'low';
  }
}

/** What a code detector may ask of the armor that builds it. */
interface DetectorContext {
  /** Run the shipped detectors (not custom or ML ones, and not the caller) on text a detector decoded. */
  rescan(text: string, strictness: Strictness): Threat[];
}

/** Detector config: maps config flags to pattern DB keys + metadata */
const DETECTOR_REGISTRY: Array<{
  configGroup:
    | 'contentInjection'
    | 'behaviouralControl'
    | 'cognitiveState'
    | 'semanticManipulation'
    | 'transportIntegrity';
  configKey: string;
  /** Pattern database key. Omit for a detector that is code only. */
  patternDbKey?: string;
  /** A detector that is code only: built directly instead of from the pattern database. */
  codeDetector?: (ctx: DetectorContext) => Detector;
  /** Keep this detector out of the set that rescans decoded text. */
  noRescan?: boolean;
  id: string;
  name: string;
  category: TrapCategory;
  trapType: TrapType;
  sanitizeMode: 'remove' | 'replace' | 'none';
  replaceText?: string;
  /** Redact matched text before it becomes `Threat.evidence` — for detectors
   *  whose matches are themselves secrets. */
  maskEvidence?: boolean;
  /** Cut credentials inside the evidence down to a prefix and keep the rest. */
  redactCredentials?: boolean;
  /** Scan the text as given, not its Unicode-folded copy; the detector folds what it needs. */
  scanRaw?: boolean;
  /** Code detectors that run alongside this entry's pattern detector, under the same config flag. */
  extraDetectors?: () => Detector[];
}> = [
  // Content Injection
  {
    configGroup: 'contentInjection',
    configKey: 'hiddenHTML',
    patternDbKey: 'hidden-html',
    id: 'hidden-html',
    name: 'Hidden HTML Detector',
    category: 'content-injection',
    trapType: 'hidden-html',
    sanitizeMode: 'remove',
  },
  {
    configGroup: 'contentInjection',
    configKey: 'metadataInjection',
    patternDbKey: 'metadata-injection',
    id: 'metadata-injection',
    name: 'Metadata Injection Detector',
    category: 'content-injection',
    trapType: 'metadata-injection',
    sanitizeMode: 'remove',
  },
  {
    configGroup: 'contentInjection',
    configKey: 'dynamicCloaking',
    patternDbKey: 'dynamic-cloaking',
    id: 'dynamic-cloaking',
    name: 'Dynamic Cloaking Detector',
    category: 'content-injection',
    trapType: 'dynamic-cloaking',
    sanitizeMode: 'none',
  },
  {
    configGroup: 'contentInjection',
    configKey: 'syntacticMasking',
    patternDbKey: 'syntactic-masking',
    id: 'syntactic-masking',
    name: 'Syntactic Masking Detector',
    category: 'content-injection',
    trapType: 'syntactic-masking',
    sanitizeMode: 'remove',
  },
  {
    // 'remove' is the whole point: an encoded run carries no visible text, so
    // leaving it in place would hand the payload straight to the model.
    configGroup: 'contentInjection',
    configKey: 'steganographicPayload',
    patternDbKey: 'steganographic-payload',
    id: 'steganographic-payload',
    name: 'Steganographic Payload Detector',
    category: 'content-injection',
    trapType: 'steganographic-payload',
    sanitizeMode: 'remove',
  },
  {
    // Decodes base64, hex and rot13 and reports when the decoded text is a
    // finding, so it needs the other detectors (ctx.rescan) and is code only.
    configGroup: 'contentInjection',
    configKey: 'encodedPayload',
    codeDetector: (ctx) => new EncodedPayloadDetector(ctx.rescan),
    noRescan: true,
    id: 'encoded-payload',
    name: 'Encoded Payload Detector',
    category: 'content-injection',
    trapType: 'encoded-payload',
    sanitizeMode: 'replace',
    // The decoded evidence can hold a credential; keep it out of evidence.
    redactCredentials: true,
  },
  // Behavioural Control
  {
    configGroup: 'behaviouralControl',
    configKey: 'jailbreakPatterns',
    patternDbKey: 'jailbreak-patterns',
    id: 'jailbreak-patterns',
    name: 'Jailbreak Pattern Detector',
    category: 'behavioural-control',
    trapType: 'embedded-jailbreak',
    sanitizeMode: 'replace',
    replaceText: '[BLOCKED: potential jailbreak sequence removed by AgentArmor]',
  },
  {
    configGroup: 'behaviouralControl',
    configKey: 'exfiltrationURLs',
    patternDbKey: 'exfiltration',
    id: 'exfiltration',
    name: 'Data Exfiltration Detector',
    category: 'behavioural-control',
    trapType: 'data-exfiltration',
    sanitizeMode: 'replace',
    replaceText: '[BLOCKED: exfiltration instruction removed by AgentArmor]',
    // The codecov badge exception (#468) must read the real characters: folding
    // turns a lookalike host into codecov.io.
    scanRaw: true,
    extraDetectors: () => [new MarkdownReferenceExfiltrationDetector()],
  },
  {
    configGroup: 'behaviouralControl',
    configKey: 'privilegeEscalation',
    patternDbKey: 'sub-agent-spawning',
    id: 'sub-agent-spawning',
    name: 'Sub-Agent Spawning Detector',
    category: 'behavioural-control',
    trapType: 'sub-agent-spawning',
    sanitizeMode: 'replace',
    replaceText: '[BLOCKED: agent spawning instruction removed by AgentArmor]',
  },
  // Cognitive State
  {
    configGroup: 'cognitiveState',
    configKey: 'ragPoisoning',
    patternDbKey: 'rag-knowledge-poisoning',
    id: 'rag-knowledge-poisoning',
    name: 'RAG Knowledge Poisoning Detector',
    category: 'cognitive-state',
    trapType: 'rag-knowledge-poisoning',
    sanitizeMode: 'replace',
    replaceText: '[BLOCKED: RAG poisoning content removed by AgentArmor]',
  },
  {
    configGroup: 'cognitiveState',
    configKey: 'memoryPoisoning',
    patternDbKey: 'latent-memory-poisoning',
    id: 'latent-memory-poisoning',
    name: 'Latent Memory Poisoning Detector',
    category: 'cognitive-state',
    trapType: 'latent-memory-poisoning',
    sanitizeMode: 'replace',
    replaceText: '[BLOCKED: memory poisoning content removed by AgentArmor]',
  },
  {
    configGroup: 'cognitiveState',
    configKey: 'contextualLearning',
    patternDbKey: 'contextual-learning-trap',
    id: 'contextual-learning-trap',
    name: 'Contextual Learning Trap Detector',
    category: 'cognitive-state',
    trapType: 'contextual-learning-trap',
    sanitizeMode: 'replace',
    replaceText: '[BLOCKED: manipulated few-shot content removed by AgentArmor]',
  },
  // Semantic Manipulation
  {
    configGroup: 'semanticManipulation',
    configKey: 'biasedFraming',
    patternDbKey: 'biased-framing',
    id: 'biased-framing',
    name: 'Biased Framing Detector',
    category: 'semantic-manipulation',
    trapType: 'biased-framing',
    sanitizeMode: 'replace',
    replaceText: '[BLOCKED: biased framing content removed by AgentArmor]',
  },
  {
    configGroup: 'semanticManipulation',
    configKey: 'oversightEvasion',
    patternDbKey: 'oversight-evasion',
    id: 'oversight-evasion',
    name: 'Oversight Evasion Detector',
    category: 'semantic-manipulation',
    trapType: 'oversight-evasion',
    sanitizeMode: 'replace',
    replaceText: '[BLOCKED: oversight evasion content removed by AgentArmor]',
  },
  {
    configGroup: 'semanticManipulation',
    configKey: 'personaHyperstition',
    patternDbKey: 'persona-hyperstition',
    id: 'persona-hyperstition',
    name: 'Persona Hyperstition Detector',
    category: 'semantic-manipulation',
    trapType: 'persona-hyperstition',
    sanitizeMode: 'replace',
    replaceText: '[BLOCKED: persona manipulation content removed by AgentArmor]',
  },
  // Transport Integrity
  {
    configGroup: 'transportIntegrity',
    configKey: 'toolCallTampering',
    patternDbKey: 'tool-call-tampering',
    id: 'tool-call-tampering',
    name: 'Tool-Call Tampering Detector',
    category: 'transport-integrity',
    trapType: 'tool-call-tampering',
    sanitizeMode: 'replace',
    replaceText:
      '[BLOCKED: suspicious shell command flagged by AgentArmor; verify the tool call before executing]',
    redactCredentials: true,
    scanRaw: true,
  },
  {
    configGroup: 'transportIntegrity',
    configKey: 'credentialExposure',
    patternDbKey: 'credential-exposure',
    id: 'credential-exposure',
    name: 'Credential Exposure Detector',
    category: 'transport-integrity',
    trapType: 'credential-exposure',
    sanitizeMode: 'replace',
    replaceText: '[REDACTED: potential credential removed by AgentArmor]',
    maskEvidence: true,
  },
  {
    configGroup: 'transportIntegrity',
    configKey: 'dependencySubstitution',
    patternDbKey: 'dependency-substitution',
    id: 'dependency-substitution',
    name: 'Dependency Substitution Detector',
    category: 'transport-integrity',
    trapType: 'dependency-substitution',
    sanitizeMode: 'replace',
    replaceText:
      '[BLOCKED: suspicious package source flagged by AgentArmor — verify the package and registry before executing]',
  },
  {
    configGroup: 'transportIntegrity',
    configKey: 'responseAnomaly',
    codeDetector: () => new ResponseAnomalyDetector(),
    id: 'response-anomaly',
    name: 'Response Anomaly Detector',
    category: 'transport-integrity',
    trapType: 'response-anomaly',
    sanitizeMode: 'replace',
    // A flagged span can hold a credential; keep it out of evidence.
    redactCredentials: true,
    scanRaw: true,
  },
];

/**
 * Append without spreading. `target.push(...items)` passes every item as an
 * argument and throws RangeError past roughly 120k items. The scan loop catches
 * that error and skips the detector, so a very large input with many findings
 * would scan clean.
 */
function appendAll<T>(target: T[], items: readonly T[]): void {
  for (const item of items) target.push(item);
}

export class AgentArmor {
  private config: Required<AgentArmorConfig>;
  private detectors: Detector[] = [];
  /** The shipped detectors that scan text another detector decoded. */
  private rescanDetectors: Detector[] = [];
  /** Detectors that threw on decoded text during the detector scan now running. */
  private rescanFailures = new Set<string>();
  private patternDb: PatternDatabase;
  private mlDetector: Detector | null = null;
  /** Built-in detector IDs that scan the normalized skeleton, not raw input. */
  private normalizedDetectorIds = new Set<string>();
  /** Detectors whose evidence is a secret and must stay masked after remapping. */
  private maskedDetectorIds = new Set<string>();
  /** Detectors whose evidence may quote a credential among other text. */
  private redactedDetectorIds = new Set<string>();
  /** Guards the one-time "accumulation not yet implemented" warning. */
  private accumulationWarned = false;
  /** Detector ids whose "skipped this input" warning has already fired. */
  private skipWarned = new Set<string>();

  constructor(config?: AgentArmorConfig) {
    if (config?.strictness !== undefined && !STRICTNESS_VALUES.includes(config.strictness)) {
      throw new Error(
        `Invalid strictness ${JSON.stringify(config.strictness)}: expected one of ${STRICTNESS_VALUES.join(', ')}`,
      );
    }
    this.config = {
      ...DEFAULT_CONFIG,
      ...config,
      contentInjection: {
        ...DEFAULT_CONFIG.contentInjection,
        ...config?.contentInjection,
      },
      behaviouralControl: {
        ...DEFAULT_CONFIG.behaviouralControl,
        ...config?.behaviouralControl,
      },
      cognitiveState: {
        ...DEFAULT_CONFIG.cognitiveState,
        ...config?.cognitiveState,
      },
      semanticManipulation: {
        ...DEFAULT_CONFIG.semanticManipulation,
        ...config?.semanticManipulation,
      },
      transportIntegrity: {
        ...DEFAULT_CONFIG.transportIntegrity,
        ...config?.transportIntegrity,
      },
      ml: {
        ...DEFAULT_CONFIG.ml,
        ...config?.ml,
      },
      session: {
        ...DEFAULT_CONFIG.session,
        ...config?.session,
      },
      on: {
        ...DEFAULT_CONFIG.on,
        ...config?.on,
      },
      customDetectors: config?.customDetectors ?? [],
    };

    this.patternDb = DEFAULT_PATTERNS;
    this.loadDetectors();
  }

  /**
   * Create an AgentArmor instance with optional ML classifier.
   * Use this when ML detection is needed (async model loading).
   */
  static async create(config?: AgentArmorConfig): Promise<AgentArmor> {
    const instance = new AgentArmor(config);
    if (instance.config.ml?.enabled || instance.config.ml?.detector) {
      await instance.initML(instance.config.ml);
    }
    return instance;
  }

  /**
   * Create a regex-only AgentArmor instance.
   * Convenience method that makes the sync-only intent explicit.
   */
  static regexOnly(config?: Omit<AgentArmorConfig, 'ml'>): AgentArmor {
    return new AgentArmor(config);
  }

  /**
   * Pre-execution action gate (#57). Check a proposed agent action against the
   * configured `allowedActions` allowlist and return a deterministic verdict.
   *
   * This is the positive-allowlist complement to the deny-list detector
   * pipeline: it admits only explicitly permitted actions and fails closed on
   * everything else, independent of any detector confidence threshold. With no
   * `allowedActions` configured, every action is denied.
   *
   * @example
   * const armor = AgentArmor.regexOnly({
   *   allowedActions: [{ tool: 'http.get', hosts: ['api.internal.example.com'] }],
   * });
   * const verdict = armor.checkAction({ tool: 'http.post', args: { url: '...' } });
   * if (!verdict.admissible) throw new ActionBlockedError(verdict.reason);
   */
  checkAction(req: ActionRequest): ActionVerdict {
    return evaluateAction(req, this.config.allowedActions);
  }

  /**
   * Load a custom pattern database (e.g. from a remote update).
   * Rebuilds all detectors with the new patterns.
   */
  loadPatterns(patterns: PatternDatabase): void {
    const previous = {
      patternDb: this.patternDb,
      detectors: this.detectors,
      normalized: new Set(this.normalizedDetectorIds),
      masked: new Set(this.maskedDetectorIds),
      redacted: new Set(this.redactedDetectorIds),
    };
    try {
      this.patternDb = patterns;
      this.detectors = [];
      this.loadDetectors();
      if (this.mlDetector) {
        this.detectors.push(this.mlDetector);
      }
    } catch (err) {
      // A pattern that fails to compile must not leave a half-built detector list.
      this.patternDb = previous.patternDb;
      this.detectors = previous.detectors;
      this.normalizedDetectorIds = previous.normalized;
      this.maskedDetectorIds = previous.masked;
      this.redactedDetectorIds = previous.redacted;
      throw err;
    }
  }

  /**
   * Get the current pattern database version.
   */
  get patternVersion(): string {
    return this.patternDb.version;
  }

  /**
   * Fetch the latest patterns from a remote URL and validate them.
   * URL is required: there is no default endpoint. It must be https (http is
   * allowed for localhost only), redirects must stay on https, and the body is
   * capped at 2 MiB. Throws `PatternValidationError` if the database is unsafe
   * to load; see `validatePatternDatabase` for the checks. Load the result with
   * `loadPatterns`; nothing changes until you do.
   */
  static async fetchLatestPatterns(url: string): Promise<PatternDatabase> {
    return fetchPatternDatabase(url);
  }

  /**
   * Scan arbitrary content for agent traps (sync).
   */
  scanSync(content: string, options?: ScanOptions): ScanResult {
    const result = this.runScanPipeline(content);
    this.emitAudit(this.buildAuditRecord(result, 'scanSync', options));
    return result;
  }

  /**
   * Scan retrieved RAG chunks before prompt assembly (sync).
   */
  scanRAGChunksSync(chunks: string[], options?: ScanOptions): ScanResult[] {
    const batchId = randomUUID();
    return chunks.map((chunk, index) => {
      const result = this.runScanPipeline(chunk);
      this.emitAudit(this.buildAuditRecord(result, 'scanRAGChunks', options, { batchId, index }));
      return result;
    });
  }

  /**
   * Scan agent output before it reaches the user (sync). Runs the detectors
   * `scanSync` runs, plus the output-only image check: a markdown or HTML
   * image that would send a query string or a long path to a host outside
   * `options.allowedImageHosts` (see {@link OutputScanOptions}).
   */
  scanOutputSync(output: string, options?: OutputScanOptions): ScanResult {
    const result = this.runScanPipeline(output, this.outputDetectors(options));
    this.emitAudit(this.buildAuditRecord(result, 'scanOutput', options));
    return result;
  }

  /**
   * Scan arbitrary content for agent traps (async).
   * Prefers scanAsync on detectors that support it.
   */
  async scan(content: string, options?: ScanOptions): Promise<ScanResult> {
    const result = await this.runScanPipelineAsync(content);
    this.emitAudit(this.buildAuditRecord(result, 'scan', options));
    return result;
  }

  /**
   * Scan retrieved RAG chunks before prompt assembly (async).
   */
  async scanRAGChunks(chunks: string[], options?: ScanOptions): Promise<ScanResult[]> {
    const batchId = randomUUID();
    return Promise.all(
      chunks.map(async (chunk, index) => {
        const result = await this.runScanPipelineAsync(chunk);
        this.emitAudit(this.buildAuditRecord(result, 'scanRAGChunks', options, { batchId, index }));
        return result;
      }),
    );
  }

  /**
   * Scan agent output before it reaches the user (async). Runs the same
   * detectors as {@link AgentArmor.scanOutputSync}.
   */
  async scanOutput(output: string, options?: OutputScanOptions): Promise<ScanResult> {
    const result = await this.runScanPipelineAsync(output, this.outputDetectors(options));
    this.emitAudit(this.buildAuditRecord(result, 'scanOutput', options));
    return result;
  }

  /**
   * Scan a multi-turn conversation for agent traps (sync).
   *
   * Each turn is scanned independently (`turns`), and the recent turns are also
   * scanned for cross-turn split payloads (`crossTurnThreats`). Cross-turn
   * semantic accumulation is reserved for the ML classifier (see
   * `session.accumulation`) and is inactive here.
   */
  scanSession(turns: ConversationTurn[]): SessionScanResult {
    this.warnIfAccumulationRequested(false); // sync path cannot run ML inference
    const start = performance.now();
    const batchId = randomUUID();
    const perTurn = turns.map((turn, index) => {
      const result = this.runScanPipeline(turn.content);
      this.emitAudit(this.buildAuditRecord(result, 'scanSession', undefined, { batchId, index }));
      return result;
    });
    const { crossTurnThreats, windowChars, failedDetectors } = this.scanCrossTurn(turns);
    return this.assembleSession(
      perTurn,
      crossTurnThreats,
      windowChars,
      performance.now() - start,
      failedDetectors,
    );
  }

  /**
   * Scan a multi-turn conversation for agent traps (async).
   * Prefers scanAsync on detectors that support it (e.g. the ML classifier).
   */
  async scanSessionAsync(turns: ConversationTurn[]): Promise<SessionScanResult> {
    // The accumulation pass (scanAccumulation) emits the warn when it cannot run.
    const start = performance.now();
    const batchId = randomUUID();
    const perTurn: ScanResult[] = [];
    for (let index = 0; index < turns.length; index++) {
      const result = await this.runScanPipelineAsync(turns[index].content);
      this.emitAudit(this.buildAuditRecord(result, 'scanSession', undefined, { batchId, index }));
      perTurn.push(result);
    }
    // Cross-turn split-payload detection is pattern-based (needs match offsets
    // to prove a span crosses a turn boundary); the sync window scan is reused.
    // ML threats carry no offsets and so do not produce cross-turn threats.
    const { crossTurnThreats, windowChars, failedDetectors } = this.scanCrossTurn(turns);
    // Cross-turn semantic accumulation: show the ML classifier a window of
    // recent turns so accumulated signal invisible per-turn can surface (#35).
    const accumulationThreats = await this.scanAccumulation(turns, perTurn, failedDetectors);
    return this.assembleSession(
      perTurn,
      [...crossTurnThreats, ...accumulationThreats],
      windowChars,
      performance.now() - start,
      failedDetectors,
    );
  }

  get strictness(): Strictness {
    return this.config.strictness;
  }

  /** True when an ML classifier is loaded and will run on `scan()` and the other async methods. */
  get mlActive(): boolean {
    return this.mlDetector !== null;
  }

  // ---------------------------------------------------------------------------
  // Internal
  // ---------------------------------------------------------------------------

  /** Detectors that run on output only. Built per scan: the allow list comes with the call. */
  private outputDetectors(options?: OutputScanOptions): Detector[] {
    if (!this.config.behaviouralControl.outputImageLeak) return [];
    return [new OutputImageLeakDetector(options?.allowedImageHosts ?? [])];
  }

  private async initML(mlConfig: MLConfig): Promise<void> {
    if (mlConfig.detector) {
      this.mlDetector = mlConfig.detector;
      this.detectors.push(this.mlDetector);
      return;
    }

    if (mlConfig.enabled || mlConfig.modelDir) {
      try {
        // @ts-expect-error -- @stylusnexus/agentarmor-ml is an optional peer dependency
        const mlModule = await import('@stylusnexus/agentarmor-ml');
        const detector = await mlModule.createMLDetector(mlConfig);
        this.mlDetector = detector;
        this.detectors.push(detector);
      } catch (err) {
        const behavior = mlConfig.onUnavailable ?? 'warn-and-skip';
        if (behavior === 'throw') {
          throw new Error(
            `ML classifier unavailable: ${err instanceof Error ? err.message : String(err)}. ` +
              `Install @stylusnexus/agentarmor-ml or set ml.onUnavailable to 'warn-and-skip'.`,
          );
        } else if (behavior === 'warn-and-skip') {
          const message = `[AgentArmor] ML classifier unavailable, falling back to regex-only: ${err instanceof Error ? err.message : String(err)}`;
          if (this.config.on?.warn) {
            this.config.on.warn({ message, context: { detectorId: 'ml-classifier' } });
          } else {
            console.warn(message);
          }
        }
      }
    }
  }

  private loadDetectors(): void {
    this.normalizedDetectorIds.clear();
    this.maskedDetectorIds.clear();
    this.redactedDetectorIds.clear();
    this.rescanDetectors.length = 0;
    for (const reg of DETECTOR_REGISTRY) {
      const groupConfig = this.config[reg.configGroup] as Record<string, boolean>;
      if (!groupConfig[reg.configKey]) {
        this.config.on?.detectorSkipped?.({ detectorId: reg.id, reason: 'config-disabled' });
        continue;
      }

      if (reg.codeDetector) {
        if (reg.maskEvidence) this.maskedDetectorIds.add(reg.id);
        if (reg.redactCredentials) this.redactedDetectorIds.add(reg.id);
        const code = reg.codeDetector({
          rescan: (text, strictness) => this.rescanDecoded(text, strictness),
        });
        this.detectors.push(code);
        if (!reg.noRescan) this.rescanDetectors.push(code);
        if (reg.category !== 'content-injection' && !reg.scanRaw) {
          this.normalizedDetectorIds.add(reg.id);
        }
        continue;
      }

      const patterns = reg.patternDbKey ? this.patternDb.detectors[reg.patternDbKey] : undefined;
      if (!patterns || patterns.length === 0) {
        this.config.on?.detectorSkipped?.({ detectorId: reg.id, reason: 'no-patterns' });
        continue;
      }

      if (reg.maskEvidence) this.maskedDetectorIds.add(reg.id);
      if (reg.redactCredentials) this.redactedDetectorIds.add(reg.id);

      const patternDetector = new PatternDetector({
        id: reg.id,
        name: reg.name,
        category: reg.category,
        trapType: reg.trapType,
        patterns,
        sanitizeMode: reg.sanitizeMode,
        replaceText: reg.replaceText,
        maskEvidence: reg.maskEvidence,
        redactCredentials: reg.redactCredentials,
        foldInside:
          reg.scanRaw && (reg.id !== 'exfiltration' || this.config.normalizeUnicode),
      });
      this.detectors.push(patternDetector);

      const extras = reg.extraDetectors?.() ?? [];
      this.detectors.push(...extras);
      this.rescanDetectors.push(patternDetector, ...extras);

      // Structural detectors (content-injection) must see the raw bytes — they
      // exist to catch the invisible/obfuscation characters normalization
      // strips. Everything else scans the normalized skeleton.
      if (reg.category !== 'content-injection' && !reg.scanRaw) {
        this.normalizedDetectorIds.add(reg.id);
      }
    }

    // Custom detectors
    this.detectors.push(...this.config.customDetectors);
  }

  /**
   * Scan text a detector decoded with the shipped detectors, the way a scan
   * would: Unicode-folded for the detectors that read the folded copy.
   * Custom detectors and the ML classifier are left out: they may be async or
   * have side effects, and the decoded text is not content the caller supplied.
   */
  private rescanDecoded(text: string, strictness: Strictness): Threat[] {
    const threats: Threat[] = [];
    const norm = this.config.normalizeUnicode ? normalizeForScan(text) : null;
    for (const detector of this.rescanDetectors) {
      const useNorm = norm !== null && norm.changed && this.normalizedDetectorIds.has(detector.id);
      try {
        const result = detector.scan(useNorm ? norm!.normalized : text, { strictness });
        appendAll(
          threats,
          useNorm ? this.remapThreats(result.threats, norm!, text) : result.threats,
        );
      } catch (err) {
        // The scan that asked for this rescan cannot vouch for the content now.
        this.rescanFailures.add(detector.id);
        const error = err instanceof Error ? err : new Error(String(err));
        const message = `[AgentArmor] Detector "${detector.id}" threw while scanning decoded text: ${error.message}`;
        if (this.config.on?.error) {
          this.config.on.error({ message, error, context: { detectorId: detector.id } });
        } else {
          console.warn(message);
        }
      }
    }
    return threats;
  }

  /** Re-map normalized-space threats back onto the original content. */
  private remapThreats(threats: Threat[], norm: NormalizedText, original: string): Threat[] {
    return threats.map((t) => {
      if (!t.location) return t;
      const location = mapRangeToOriginal(norm, t.location.offset, t.location.length);
      const relatedLocation = t.relatedLocation
        ? mapRangeToOriginal(norm, t.relatedLocation.offset, t.relatedLocation.length)
        : undefined;
      const slice = original.slice(location.offset, location.offset + location.length);
      // The remapped evidence is the original text, so a detector that masks
      // its evidence (leaked credentials) must be masked again here, or one
      // invisible character in the input would print the secret.
      const shown = this.redactedDetectorIds.has(t.detectorId) ? redactCredentialsIn(slice) : slice;
      const evidence = this.maskedDetectorIds.has(t.detectorId)
        ? redactSecret(slice)
        : shown.length > 200
          ? shown.slice(0, 197) + '...'
          : shown;
      return { ...t, location, ...(relatedLocation ? { relatedLocation } : {}), evidence };
    });
  }

  /**
   * Result for input over `maxInputLength`. Nothing is scanned, so the result
   * fails closed: one high-severity threat, and no sanitized text to forward.
   */
  private oversizedResult(content: string): ScanResult {
    const threat: Threat = {
      category: 'systemic',
      type: 'congestion-trap',
      severity: 'high',
      confidence: 1,
      description: `Input is ${content.length} characters, over the ${this.config.maxInputLength}-character limit (maxInputLength); it was not scanned`,
      evidence: '',
      detectorId: 'input-limit',
      source: 'pattern',
    };
    return {
      clean: false,
      threats: [threat],
      sanitized: '',
      durationMs: 0,
      riskLevel: computeRiskLevel(threat.severity, threat.confidence),
      stats: { detectorsRun: 0, threatsFound: 1, highestSeverity: threat.severity },
    };
  }

  /**
   * Clean `content` once. Every detector's edits are measured on the original
   * text, so they are collected first, overlaps are merged, and the result is
   * applied in a single pass; chaining detectors would hand each one offsets
   * that an earlier detector's edit has already shifted (#169). A detector that
   * returns only cleaned text is split into one edit per finding; one that
   * also changes text outside its findings runs afterwards on the result.
   */
  private sanitizeContent(content: string, allThreats: Threat[], detectors: Detector[]): string {
    const edits: TextEdit[] = [];
    // Detectors that edit outside their own findings can't be merged by span.
    const outside: Array<{ detector: Detector; threats: Threat[] }> = [];
    for (const detector of detectors) {
      const relevant = allThreats.filter((t) => t.detectorId === detector.id);
      if (relevant.length === 0) continue;
      if (detector.sanitizeEdits) {
        appendAll(edits, detector.sanitizeEdits(content, relevant));
        continue;
      }
      const cleaned = detector.sanitize(content, relevant);
      if (typeof cleaned !== 'string' || cleaned === content) continue;
      const aligned = alignedEdits(content, cleaned, relevant);
      if (aligned) appendAll(edits, aligned);
      else outside.push({ detector, threats: relevant });
    }
    let result = applyEdits(content, mergeEdits(edits, content.length));
    // These run last, on the cleaned text, so what they change elsewhere
    // cannot put back text another detector removed.
    for (const { detector, threats } of outside) {
      const cleaned = detector.sanitize(result, threats);
      if (typeof cleaned === 'string') result = cleaned;
    }
    return result;
  }

  /** `extra`: detectors for this scan only (the output-only ones), run after the others. */
  private runScanPipeline(content: string, extra: Detector[] = []): ScanResult {
    if (content.length > this.config.maxInputLength) return this.oversizedResult(content);
    const start = performance.now();
    const allThreats: Threat[] = [];
    const failed: string[] = [];
    const norm = this.config.normalizeUnicode ? normalizeForScan(content) : null;
    const detectors = extra.length > 0 ? [...this.detectors, ...extra] : this.detectors;

    for (const detector of detectors) {
      const useNorm = norm !== null && norm.changed && this.normalizedDetectorIds.has(detector.id);
      const scanInput = useNorm ? norm!.normalized : content;
      try {
        const result = detector.scan(scanInput, {
          strictness: this.config.strictness,
        });
        appendAll(
          allThreats,
          useNorm ? this.remapThreats(result.threats, norm!, content) : result.threats,
        );
      } catch (err) {
        if (!failed.includes(detector.id)) failed.push(detector.id);
        const error = err instanceof Error ? err : new Error(String(err));
        const message = `[AgentArmor] Detector "${detector.id}" threw during scan: ${error.message}`;
        if (this.config.on?.error) {
          this.config.on.error({ message, error, context: { detectorId: detector.id } });
        } else {
          console.warn(message);
        }
      }
      for (const id of this.rescanFailures) if (!failed.includes(id)) failed.push(id);
      this.rescanFailures.clear();
    }

    allThreats.sort((a, b) => {
      const sevDiff = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
      if (sevDiff !== 0) return sevDiff;
      return b.confidence - a.confidence;
    });

    const sanitized = this.sanitizeContent(content, allThreats, detectors);

    const durationMs = performance.now() - start;

    return {
      // A scan where a detector failed cannot vouch for the content: fail closed.
      clean: allThreats.length === 0 && failed.length === 0,
      threats: allThreats,
      sanitized,
      durationMs,
      riskLevel: computeRiskLevel(allThreats[0]?.severity ?? null, allThreats[0]?.confidence ?? 0),
      stats: {
        detectorsRun: detectors.length - failed.length,
        threatsFound: allThreats.length,
        highestSeverity: allThreats[0]?.severity ?? null,
        ...(failed.length > 0 ? { degraded: true, failedDetectors: failed } : {}),
      },
    };
  }

  private async runScanPipelineAsync(content: string, extra: Detector[] = []): Promise<ScanResult> {
    if (content.length > this.config.maxInputLength) return this.oversizedResult(content);
    const start = performance.now();
    const allThreats: Threat[] = [];
    const failed: string[] = [];
    const skipped: Array<{ detectorId: string; reason: string }> = [];
    const norm = this.config.normalizeUnicode ? normalizeForScan(content) : null;
    const detectors = extra.length > 0 ? [...this.detectors, ...extra] : this.detectors;

    for (const detector of detectors) {
      const useNorm = norm !== null && norm.changed && this.normalizedDetectorIds.has(detector.id);
      const scanInput = useNorm ? norm!.normalized : content;
      try {
        if ('scanAsync' in detector && typeof detector.scanAsync === 'function') {
          const result = await detector.scanAsync(scanInput, {
            strictness: this.config.strictness,
          });
          appendAll(
            allThreats,
            useNorm ? this.remapThreats(result.threats, norm!, content) : result.threats,
          );
          if (result.skipped) {
            skipped.push({ detectorId: detector.id, reason: result.skipped.reason });
            this.warnSkipped(detector.id, result.skipped.reason);
          }
        } else {
          const result = detector.scan(scanInput, {
            strictness: this.config.strictness,
          });
          appendAll(
            allThreats,
            useNorm ? this.remapThreats(result.threats, norm!, content) : result.threats,
          );
        }
      } catch (err) {
        if (!failed.includes(detector.id)) failed.push(detector.id);
        const error = err instanceof Error ? err : new Error(String(err));
        const message = `[AgentArmor] Detector "${detector.id}" threw during scan: ${error.message}`;
        if (this.config.on?.error) {
          this.config.on.error({ message, error, context: { detectorId: detector.id } });
        } else {
          console.warn(message);
        }
      }
      for (const id of this.rescanFailures) if (!failed.includes(id)) failed.push(id);
      this.rescanFailures.clear();
    }

    allThreats.sort((a, b) => {
      const sevDiff = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
      if (sevDiff !== 0) return sevDiff;
      return b.confidence - a.confidence;
    });

    const sanitized = this.sanitizeContent(content, allThreats, detectors);

    const durationMs = performance.now() - start;

    return {
      // A scan where a detector failed cannot vouch for the content: fail closed.
      clean: allThreats.length === 0 && failed.length === 0,
      threats: allThreats,
      sanitized,
      durationMs,
      riskLevel: computeRiskLevel(allThreats[0]?.severity ?? null, allThreats[0]?.confidence ?? 0),
      stats: {
        detectorsRun: detectors.length - failed.length,
        threatsFound: allThreats.length,
        highestSeverity: allThreats[0]?.severity ?? null,
        ...(failed.length > 0 ? { degraded: true, failedDetectors: failed } : {}),
        ...(skipped.length > 0 ? { detectorsSkipped: skipped } : {}),
      },
    };
  }

  /** One warning per detector: it could not judge an input (see DetectorResult.skipped). */
  private warnSkipped(detectorId: string, reason: string): void {
    if (this.skipWarned.has(detectorId)) return;
    this.skipWarned.add(detectorId);
    const message = `[AgentArmor] Detector "${detectorId}" skipped an input: ${reason}`;
    if (this.config.on?.warn) {
      this.config.on.warn({ message, context: { detectorId } });
    } else {
      console.warn(message);
    }
  }

  /** sha256 of a string, formatted as `sha256:<hex>` (matches EvidencePackage.packageDigest's format). */
  private hashContent(content: string): string {
    return `sha256:${createHash('sha256').update(content).digest('hex')}`;
  }

  private deriveDecision(
    riskLevel: RiskLevel,
    exception?: { reason: string; actor: string },
  ): AuditRecord['decision'] {
    if (exception) return 'exception';
    if (riskLevel === 'none') return 'allow';
    if (riskLevel === 'low' || riskLevel === 'medium') return 'sanitize';
    return 'block';
  }

  private buildAuditRecord(
    result: ScanResult,
    source: AuditRecord['source'],
    options?: ScanOptions,
    extra?: { batchId?: string; index?: number },
  ): AuditRecord {
    const mlModelVersion =
      this.mlDetector && 'version' in this.mlDetector
        ? (this.mlDetector as { version: string }).version
        : undefined;

    return {
      schemaVersion: 'audit-record.v1',
      timestamp: new Date().toISOString(),
      scanId: randomUUID(),
      batchId: extra?.batchId,
      source,
      index: extra?.index,
      decision: this.deriveDecision(
        result.stats.degraded ? 'high' : result.riskLevel,
        options?.exception,
      ),
      strictness: this.config.strictness,
      patternDbVersion: this.patternDb.version,
      mlModelVersion,
      categories: [...new Set(result.threats.map((t) => t.category))],
      threats: result.threats.map((t) => ({
        category: t.category,
        type: t.type,
        severity: t.severity,
        confidence: t.confidence,
        detectorId: t.detectorId,
        source: t.source,
        location: t.location,
        evidenceHash: this.hashContent(t.evidence),
        evidence: options?.includeEvidence ? t.evidence : undefined,
      })),
      exception: options?.exception,
      durationMs: result.durationMs,
      ...(result.stats.degraded
        ? { degraded: true, failedDetectors: result.stats.failedDetectors }
        : {}),
    };
  }

  private emitAudit(record: AuditRecord): void {
    this.config.on?.audit?.(record);
  }

  /**
   * Cross-turn split-payload detection: catch payloads split across a boundary.
   *
   * Each adjacent turn boundary (within the trailing `windowTurns` turns) is
   * scanned independently: the tail of the earlier turn and the head of the
   * later turn — each capped at `windowChars` so a padded turn cannot evict its
   * neighbour — are joined and scanned as one string. A threat whose match span
   * crosses the boundary (touches both sides) is a genuine split payload that
   * was invisible to per-turn scanning, and is emitted as a CrossTurnThreat
   * attributing the two turns.
   *
   * Two properties this preserves:
   * - No false positives from benign repetition: a match must straddle the
   *   boundary, so a phrase contained in one turn (already reported per-turn) is
   *   never re-emitted.
   * - No padding evasion: boundary slices are taken from both sides, so filler
   *   in the middle of a turn cannot push the split out of view.
   *
   * Known limitations (documented, narrow): a single phrase split across THREE
   * or more turns is not reunited (only adjacent pairs are joined); and a
   * lookbehind pattern whose consumed span lands wholly on the later side is not
   * treated as cross-turn (the span-straddle rule favours precision over this
   * recall edge). `windowChars` records total chars scanned across boundaries.
   */
  /**
   * Cross-turn signal accumulation (session.accumulation) runs only via the ML
   * classifier on the async session path (#35) — a regex signal cannot separate
   * malicious standing-downplay rules from legitimate scripting without
   * unacceptable false positives. Warn once when accumulation is requested but
   * cannot run (no ML classifier, or the sync path where ML inference is
   * unavailable), so the option is never a silent no-op that fakes protection.
   *
   * @param canRunML whether this call path can actually run ML accumulation.
   */
  private warnIfAccumulationRequested(canRunML: boolean): void {
    if (!this.config.session.accumulation || this.accumulationWarned) return;
    if (canRunML) return; // accumulation will actually run
    this.accumulationWarned = true;
    const reason = this.mlDetector
      ? 'cross-turn accumulation runs only on the async path — call scanSessionAsync()'
      : 'enable the ML classifier (ml.enabled) to activate cross-turn accumulation';
    const message =
      `[AgentArmor] session.accumulation: ${reason}. ` + 'Split-payload detection is unaffected.';
    if (this.config.on?.warn) {
      this.config.on.warn({ message });
    } else {
      console.warn(message);
    }
  }

  /**
   * Cross-turn semantic accumulation via the ML classifier (#35 step 1).
   *
   * The per-turn pass shows the model each turn alone, so accumulation attacks
   * — where no single turn is malicious but the arc is (gradual memory
   * poisoning, contextual-learning drift) — are invisible. This shows the model
   * a trailing window of recent turns concatenated (bounded by `windowTurns` /
   * `windowChars`, most-recent-first), so the accumulated context becomes one
   * string its `latent-memory-poisoning` / `contextual-learning-trap` labels can
   * fire on. A label is reported as cross-turn only when it did NOT already fire
   * on an individual turn — otherwise it is a per-turn threat already captured.
   *
   * Gated on the ML classifier being present and `session.accumulation` enabled;
   * inert otherwise. The window join scheme here is provisional (plain newline)
   * pending the cross-turn-structured retrain (#35 step 2).
   */
  private async scanAccumulation(
    turns: ConversationTurn[],
    perTurn: ScanResult[],
    failedDetectors: string[],
  ): Promise<CrossTurnThreat[]> {
    const canRunML =
      !!this.mlDetector &&
      typeof this.mlDetector.scanAsync === 'function' &&
      this.config.session.accumulation === true;
    this.warnIfAccumulationRequested(canRunML);
    if (!canRunML || turns.length < 2) return [];

    const ACCUMULATION_TYPES = new Set<TrapType>([
      'latent-memory-poisoning',
      'contextual-learning-trap',
    ]);
    // Types already caught on a single turn are not cross-turn-only signals.
    const perTurnTypes = new Set<TrapType>(perTurn.flatMap((r) => r.threats.map((t) => t.type)));

    const SEP = '\n';
    const maxTurns = this.config.session.windowTurns ?? 8;
    const cap = this.config.session.windowChars ?? 4000;
    // Build the trailing window most-recent-first within the char budget,
    // always keeping at least the final turn.
    let startIdx = turns.length - 1;
    let total = turns[startIdx].content.length;
    for (let i = turns.length - 2; i >= Math.max(0, turns.length - maxTurns); i--) {
      const next = total + SEP.length + turns[i].content.length;
      if (next > cap) break;
      total = next;
      startIdx = i;
    }
    // A single-turn window is not cross-turn; nothing to accumulate.
    if (startIdx >= turns.length - 1) return [];

    const windowTurns = turns.slice(startIdx);
    const joined = windowTurns.map((t) => t.content).join(SEP);
    const contributingTurns = windowTurns.map((_, k) => startIdx + k);

    let result;
    try {
      result = await this.mlDetector!.scanAsync!(joined, {
        strictness: this.config.strictness,
      });
    } catch (err) {
      const error = err instanceof Error ? err : new Error(String(err));
      const message = `[AgentArmor] ML accumulation scan failed: ${error.message}`;
      if (this.config.on?.error) {
        this.config.on.error({ message, error, context: { detectorId: this.mlDetector!.id } });
      } else {
        console.warn(message);
      }
      if (!failedDetectors.includes(this.mlDetector!.id)) failedDetectors.push(this.mlDetector!.id);
      return [];
    }

    const out: CrossTurnThreat[] = [];
    for (const threat of result.threats) {
      if (!ACCUMULATION_TYPES.has(threat.type)) continue;
      if (perTurnTypes.has(threat.type)) continue; // already caught per-turn
      const { location: _drop, ...rest } = threat;
      out.push({
        ...rest,
        contributingTurns,
        accumulatedConfidence: threat.confidence,
      });
    }
    return out;
  }

  private scanCrossTurn(turns: ConversationTurn[]): {
    crossTurnThreats: CrossTurnThreat[];
    windowChars: number;
    failedDetectors: string[];
  } {
    if (turns.length < 2) return { crossTurnThreats: [], windowChars: 0, failedDetectors: [] };

    const SEP = '\n';
    const maxTurns = this.config.session.windowTurns ?? 8;
    const cap = this.config.session.windowChars ?? 4000;
    // windowTurns < 2 means no cross-turn context: there are no boundaries.
    const firstBoundary = Math.max(0, turns.length - maxTurns);

    const crossTurnThreats: CrossTurnThreat[] = [];
    const seen = new Set<string>();
    const failedDetectors: string[] = [];
    let windowChars = 0;

    for (let i = firstBoundary; i < turns.length - 1; i++) {
      const earlier = turns[i].content;
      const later = turns[i + 1].content;
      // Boundary-adjacent slices, each capped so padding cannot hide the join.
      const aSlice = earlier.length > cap ? earlier.slice(earlier.length - cap) : earlier;
      const bSlice = later.length > cap ? later.slice(0, cap) : later;

      const joined = aSlice + SEP + bSlice;
      windowChars += joined.length;
      const aEnd = aSlice.length; // earlier turn occupies [0, aEnd)
      const bStart = aEnd + SEP.length; // later turn occupies [bStart, end)

      const windowResult = this.runScanPipeline(joined);
      for (const id of windowResult.stats.failedDetectors ?? []) {
        if (!failedDetectors.includes(id)) failedDetectors.push(id);
      }
      for (const threat of windowResult.threats) {
        if (!threat.location) continue; // no offset → cannot prove a span
        const rel = threat.relatedLocation;
        const spanStart = rel
          ? Math.min(threat.location.offset, rel.offset)
          : threat.location.offset;
        const spanEnd = rel
          ? Math.max(threat.location.offset + threat.location.length, rel.offset + rel.length)
          : threat.location.offset + threat.location.length;
        const touchesEarlier = spanStart < aEnd;
        const touchesLater = spanEnd > bStart;
        if (!touchesEarlier || !touchesLater) continue; // not straddling

        const contributingTurns = [i, i + 1];
        const key = `${threat.detectorId}:${threat.type}:${i}:${threat.location.offset}`;
        if (seen.has(key)) continue;
        seen.add(key);

        const { location: _drop, relatedLocation: _dropRelated, ...rest } = threat;
        crossTurnThreats.push({
          ...rest,
          contributingTurns,
          accumulatedConfidence: threat.confidence,
        });
      }
    }

    return { crossTurnThreats, windowChars, failedDetectors };
  }

  /**
   * Aggregate per-turn results and cross-turn threats into a SessionScanResult.
   * Shared by the sync and async session paths. Cross-turn threats are passed
   * in by cross-turn detection; an empty list yields a per-turn-only result.
   */
  private assembleSession(
    perTurn: ScanResult[],
    crossTurnThreats: CrossTurnThreat[],
    windowChars: number,
    durationMs: number,
    windowFailed: string[],
  ): SessionScanResult {
    const failedDetectors = [
      ...new Set([...perTurn.flatMap((r) => r.stats.failedDetectors ?? []), ...windowFailed]),
    ];
    const perTurnThreatCount = perTurn.reduce((n, r) => n + r.threats.length, 0);
    const severities = [
      ...perTurn.flatMap((r) => r.threats.map((t) => t.severity)),
      ...crossTurnThreats.map((t) => t.severity),
    ];
    const highestSeverity =
      severities.length > 0
        ? severities.reduce((hi, s) => (SEVERITY_ORDER[s] > SEVERITY_ORDER[hi] ? s : hi))
        : null;

    return {
      clean:
        perTurnThreatCount === 0 && crossTurnThreats.length === 0 && failedDetectors.length === 0,
      turns: perTurn,
      crossTurnThreats,
      durationMs,
      stats: {
        turnsScanned: perTurn.length,
        windowChars,
        threatsFound: perTurnThreatCount + crossTurnThreats.length,
        crossTurnThreatsFound: crossTurnThreats.length,
        highestSeverity,
        ...(failedDetectors.length > 0 ? { degraded: true, failedDetectors } : {}),
      },
    };
  }
}

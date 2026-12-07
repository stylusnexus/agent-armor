"""Offline tests for the model publisher."""

import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from ml.train import push_to_hub


class PublishRevisionTests(unittest.TestCase):
    def setUp(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(push_to_hub, "ROOT", directory))
        self.enterContext(patch.object(push_to_hub, "ONNX_DIR", directory))
        self.enterContext(patch.object(push_to_hub, "OUTPUT_DIR", directory))
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.api_factory = self.enterContext(patch.object(push_to_hub, "HfApi", autospec=True))
        self.api = self.api_factory.return_value
        self.api.whoami.return_value = {"name": "test-maintainer"}
        self.api.list_repo_refs.return_value = SimpleNamespace(branches=[], tags=[])

    def publish(self, revision, *options):
        with patch("sys.argv", ["push_to_hub", "--revision", revision, *options]):
            push_to_hub.main()

    def test_shipped_revisions_are_reserved_without_hub_access(self):
        for revision in ("main", "v2", "v3"):
            with self.subTest(revision=revision):
                with self.assertRaisesRegex(SystemExit, "a shipped client uses this revision"):
                    self.publish(revision)
        self.api_factory.assert_not_called()

    def test_revision_requires_a_branch_name_without_a_ref_prefix(self):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as error:
                self.publish("refs/heads/v3")
        self.assertEqual(error.exception.code, 2)
        self.api_factory.assert_not_called()

    def test_existing_branch_or_tag_is_refused_before_any_upload(self):
        for branches, tags in ((["preview"], []), ([], ["preview"])):
            with self.subTest(branches=branches, tags=tags):
                self.api.list_repo_refs.return_value = SimpleNamespace(
                    branches=[SimpleNamespace(name=name) for name in branches],
                    tags=[SimpleNamespace(name=name) for name in tags],
                )
                with self.assertRaisesRegex(SystemExit, "this branch or tag already exists"):
                    self.publish("preview")
        self.api.create_branch.assert_not_called()
        self.api.create_commit.assert_not_called()

    def test_fresh_branch_is_created_and_uploaded_to(self):
        self.publish("preview", "--base-revision", "v3")
        self.api.create_branch.assert_called_once_with(
            repo_id=push_to_hub.REPO_ID,
            repo_type="model",
            branch="preview",
            revision="v3",
            exist_ok=False,
        )
        self.api.create_commit.assert_called_once()
        self.assertEqual(self.api.create_commit.call_args.kwargs["revision"], "preview")

    def test_branch_creation_conflict_stops_the_upload(self):
        self.api.create_branch.side_effect = RuntimeError("branch already exists")
        with self.assertRaisesRegex(RuntimeError, "branch already exists"):
            self.publish("preview")
        self.api.create_commit.assert_not_called()

    def test_dry_run_does_not_contact_hub(self):
        self.publish("preview", "--dry-run")
        self.assertTrue((push_to_hub.ONNX_DIR / "README.md").is_file())
        self.api_factory.assert_not_called()

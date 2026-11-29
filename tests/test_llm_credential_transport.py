"""Per-family credential headers and request URLs, with no service runtime.

Loaded by path the way the tenant-routing tests beside it are, so this runs
without either service's dependencies installed.
"""

from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
AGENTS = ROOT / "services/agents/app/llm/credential_transport.py"
API = ROOT / "services/api/app/services/llm_credential_transport.py"
AGENTS_CLOUD = ROOT / "services/agents/app/llm/cloud_auth.py"
API_CLOUD = ROOT / "services/api/app/services/llm_cloud_auth.py"
spec = importlib.util.spec_from_file_location("credential_transport", AGENTS)
assert spec and spec.loader
transport = importlib.util.module_from_spec(spec)
spec.loader.exec_module(transport)


class VendoredCopiesTests(unittest.TestCase):
    def test_services_use_identical_rules(self) -> None:
        """Two images, one answer. A family added to one and not the other is
        a tenant whose triage and whose Explain disagree about how to
        authenticate."""
        self.assertEqual(AGENTS.read_bytes(), API.read_bytes())

    def test_services_sign_and_exchange_credentials_identically(self) -> None:
        """The same contract for the module that resolves cloud credentials.

        Drift here is worse than in the pure rules: one service would sign
        with a different canonical request, or exchange against a different
        token endpoint, and only one of a tenant's two call paths would work.
        """
        self.assertEqual(AGENTS_CLOUD.read_bytes(), API_CLOUD.read_bytes())

    def test_the_cloud_module_imports_nothing_first_party(self) -> None:
        """It is vendored into a service whose package layout differs, so a
        first-party import would resolve in one image and not the other."""
        import ast

        tree = ast.parse(API_CLOUD.read_text())
        roots = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                roots.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                roots.add((node.module or "").split(".")[0])
                if node.level:
                    self.fail("a relative import cannot resolve in both services")
        self.assertNotIn("app", roots)


class AuthHeaderTests(unittest.TestCase):
    def test_every_bearer_family_sends_exactly_one_authorization_header(self) -> None:
        for provider in ("openai", "anthropic", "local-ollama", "local-vllm", "local-litellm", "custom"):
            with self.subTest(provider=provider):
                headers = transport.auth_headers(provider, "sk-test")
                self.assertEqual(headers, {"Authorization": "Bearer sk-test"})

    def test_azure_sends_its_own_header_and_no_bearer_token(self) -> None:
        """The defect this family was added to fix. A bearer token alongside
        `api-key` puts the same secret in two places and leaves one of them
        on the wire for a service that will not read it as a credential."""
        headers = transport.auth_headers("azure-openai", "azure-secret")
        self.assertEqual(headers, {"api-key": "azure-secret"})
        self.assertNotIn("Authorization", headers)

    def test_a_missing_key_does_not_become_the_literal_none(self) -> None:
        self.assertEqual(transport.auth_headers("openai", None), {"Authorization": "Bearer "})
        self.assertEqual(transport.auth_headers("azure-openai", None), {"api-key": ""})


class UnroutableTests(unittest.TestCase):
    def test_a_per_deployment_family_without_an_endpoint_is_unroutable(self) -> None:
        """Returning False here is how a tenant's Azure key reached the
        deployment's own gateway: `tenant_route` fell through to `env_base`,
        `same_endpoint` then matched it against itself, and the credential
        went to a destination the tenant never chose."""
        for provider in ("azure-openai", "local-ollama", "local-vllm", "local-litellm", "custom"):
            with self.subTest(provider=provider):
                self.assertTrue(transport.is_unroutable(provider, None))
                self.assertTrue(transport.is_unroutable(provider, ""))
                self.assertTrue(transport.is_unroutable(provider, "   "))
                self.assertFalse(transport.is_unroutable(provider, "https://r.example/"))

    def test_a_family_with_a_universal_default_is_always_routable(self) -> None:
        for provider in ("openai", "anthropic"):
            with self.subTest(provider=provider):
                self.assertFalse(transport.is_unroutable(provider, None))


class CompletionsUrlTests(unittest.TestCase):
    def test_openai_compatible_bases_keep_the_existing_convention(self) -> None:
        cases = {
            "https://api.openai.com/v1": "https://api.openai.com/v1/chat/completions",
            "http://litellm:4000/v1": "http://litellm:4000/v1/chat/completions",
            "https://host.example": "https://host.example/v1/chat/completions",
            "https://host.example/v1/chat/completions": "https://host.example/v1/chat/completions",
            "https://host.example/v1/": "https://host.example/v1/chat/completions",
        }
        for base, expected in cases.items():
            with self.subTest(base=base):
                self.assertEqual(transport.completions_url("custom", base, "any-model"), expected)

    def test_an_empty_base_falls_back_rather_than_building_a_broken_url(self) -> None:
        self.assertEqual(
            transport.completions_url("openai", "", "gpt-4o-mini"),
            transport.DEFAULT_OPENAI_CHAT_COMPLETIONS_URL,
        )

    def test_azure_addresses_the_deployment_in_the_path_with_a_dated_version(self) -> None:
        self.assertEqual(
            transport.completions_url("azure-openai", "https://r.openai.azure.com", "my-deployment"),
            "https://r.openai.azure.com/openai/deployments/my-deployment/chat/completions"
            f"?api-version={transport.DEFAULT_AZURE_API_VERSION}",
        )

    def test_azure_does_not_double_the_openai_segment(self) -> None:
        """A resource URL pasted out of the portal often already ends in
        `/openai`. Appending blindly produced `/openai/openai/deployments/...`."""
        self.assertEqual(
            transport.completions_url("azure-openai", "https://r.openai.azure.com/openai", "d1"),
            "https://r.openai.azure.com/openai/deployments/d1/chat/completions"
            f"?api-version={transport.DEFAULT_AZURE_API_VERSION}",
        )

    def test_azure_honours_a_tenant_pinned_api_version(self) -> None:
        url = transport.completions_url(
            "azure-openai", "https://r.openai.azure.com", "d1", settings={"api_version": "2025-01-01-preview"}
        )
        self.assertTrue(url.endswith("?api-version=2025-01-01-preview"))

    def test_a_non_string_api_version_falls_back_instead_of_corrupting_the_url(self) -> None:
        for bad in ({"api_version": 20240101}, {"api_version": ""}, {"api_version": None}, {}):
            with self.subTest(bad=bad):
                url = transport.completions_url("azure-openai", "https://r.openai.azure.com", "d1", settings=bad)
                self.assertTrue(url.endswith(f"?api-version={transport.DEFAULT_AZURE_API_VERSION}"))

    def test_a_deployment_name_cannot_escape_its_path_segment(self) -> None:
        """The deployment name is tenant input going into a URL path."""
        url = transport.completions_url("azure-openai", "https://r.openai.azure.com", "../../evil?x=1")
        self.assertIn("/openai/deployments/..%2F..%2Fevil%3Fx%3D1/chat/completions", url)
        self.assertNotIn("/evil?x=1/", url)

    def test_a_full_azure_endpoint_is_not_retargeted_at_another_deployment(self) -> None:
        base = "https://r.openai.azure.com/openai/deployments/already/chat/completions"
        url = transport.completions_url("azure-openai", base, "something-else")
        self.assertTrue(url.startswith(base))
        self.assertNotIn("something-else", url)

    def test_an_api_version_already_on_the_base_is_not_dropped(self) -> None:
        base = "https://r.openai.azure.com/openai/deployments/d1/chat/completions?api-version=2024-02-01"
        url = transport.completions_url("azure-openai", base, "d1")
        self.assertIn("api-version=2024-02-01", url)


class CloudFamilyUrlTests(unittest.TestCase):
    def test_gemini_needs_only_a_key(self) -> None:
        """One canonical endpoint, like openai and anthropic, so a pasted key
        is a complete configuration. This is what discussion #1548 asked for
        and had to answer with environment variables."""
        self.assertEqual(
            transport.completions_url("google-gemini", "", "gemini-2.0-flash"),
            f"{transport.GEMINI_OPENAI_BASE}/chat/completions",
        )

    def test_gemini_still_honours_an_explicit_endpoint(self) -> None:
        self.assertEqual(
            transport.completions_url("google-gemini", "https://proxy.example/v1", "m"),
            "https://proxy.example/v1/chat/completions",
        )

    def test_bedrock_accepts_every_base_an_operator_reasonably_pastes(self) -> None:
        root = "https://bedrock-runtime.us-east-1.amazonaws.com"
        expected = f"{root}/openai/v1/chat/completions"
        for base in (root, f"{root}/openai", f"{root}/openai/v1", expected, f"{root}/openai/v1/"):
            with self.subTest(base=base):
                self.assertEqual(transport.completions_url("aws-bedrock", base, "m"), expected)

    def test_vertex_builds_the_project_and_location_path(self) -> None:
        url = transport.completions_url(
            "google-vertex",
            "https://us-central1-aiplatform.googleapis.com",
            "google/gemini-2.0-flash",
            settings={"project_id": "demo-project", "region": "us-central1"},
        )
        self.assertEqual(
            url,
            "https://us-central1-aiplatform.googleapis.com/v1/projects/demo-project"
            "/locations/us-central1/endpoints/openapi/chat/completions",
        )

    def test_vertex_defaults_its_location_but_never_its_project(self) -> None:
        url = transport.completions_url(
            "google-vertex", "https://aiplatform.googleapis.com", "m", settings={"project_id": "p"}
        )
        self.assertIn("/locations/global/", url)

    def test_vertex_does_not_override_a_full_path_a_tenant_pasted(self) -> None:
        base = "https://private.example/v1/projects/p/locations/l/endpoints/openapi/chat/completions"
        self.assertEqual(transport.completions_url("google-vertex", base, "m", settings={"project_id": "other"}), base)

    def test_a_project_id_cannot_escape_its_path_segment(self) -> None:
        url = transport.completions_url(
            "google-vertex", "https://aiplatform.googleapis.com", "m", settings={"project_id": "../../evil"}
        )
        self.assertIn("/projects/..%2F..%2Fevil/", url)

    def test_the_cloud_families_all_require_their_own_endpoint(self) -> None:
        for provider in ("google-vertex", "aws-bedrock"):
            with self.subTest(provider=provider):
                self.assertTrue(transport.is_unroutable(provider, None))
        # Gemini has a canonical endpoint, so it is routable on a key alone.
        self.assertFalse(transport.is_unroutable("google-gemini", None))


class ModelsUrlTests(unittest.TestCase):
    def test_openai_compatible_families_list_beside_their_completions_route(self) -> None:
        self.assertEqual(transport.models_url("custom", "http://litellm:4000/v1"), "http://litellm:4000/v1/models")
        self.assertEqual(transport.models_url("openai", "https://api.openai.com"), "https://api.openai.com/v1/models")

    def test_azure_reports_that_it_cannot_be_listed_rather_than_listing_wrongly(self) -> None:
        """Azure's data plane lists models; a request needs the deployment
        name the tenant chose. A list fetched there is confidently wrong, and
        a selector that silently empties reads as a failed fetch."""
        self.assertIsNone(transport.models_url("azure-openai", "https://r.openai.azure.com"))

    def test_no_base_is_not_discoverable(self) -> None:
        self.assertIsNone(transport.models_url("custom", ""))

    def test_gemini_lists_from_its_canonical_endpoint(self) -> None:
        self.assertEqual(transport.models_url("google-gemini", ""), f"{transport.GEMINI_OPENAI_BASE}/models")

    def test_the_per_project_cloud_families_report_that_they_cannot_be_listed(self) -> None:
        """Each for its own reason, and all three must say so rather than
        return an empty list that reads as a broken fetch."""
        self.assertIsNone(transport.models_url("google-vertex", "https://aiplatform.googleapis.com"))
        self.assertIsNone(transport.models_url("aws-bedrock", "https://bedrock-runtime.us-east-1.amazonaws.com"))


if __name__ == "__main__":
    unittest.main()

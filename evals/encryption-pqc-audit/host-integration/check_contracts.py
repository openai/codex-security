#!/usr/bin/env python3
"""Validate controlled encryption examples against current host schemas."""

import argparse
import copy
import hashlib
import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012


def read(path):
    return json.loads(path.read_text())


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class HostFit(unittest.TestCase):
    def example(self, name):
        return read(self.evals / 'contract-examples' / (name + '.json'))

    def validator(self, path, fragment=''):
        uri = read(self.host / path)['$id'] + fragment
        return Draft202012Validator(
            {'$ref': uri}, registry=self.registry, format_checker=FormatChecker()
        )

    def test_reviewed_host_provenance(self):
        target = read(self.skill / 'references/codex-security-compatibility.json')['compatibility_target']
        self.assertEqual(target['repository'], 'https://github.com/openai/codex-security')
        self.assertRegex(target['revision'], r'^[0-9a-f]{40}$')
        if self.verify_reviewed_source:
            for name, expected in target['files'].items():
                with self.subTest(name=name):
                    self.assertEqual(sha(self.host / name), expected['sha256'])
        self.assertEqual(read(self.skill / 'source-manifest.json')['codex_security_compatibility_sha256'], sha(self.skill / 'references/codex-security-compatibility.json'))

    def test_synthetic_fixture_integrity(self):
        manifest = read(self.evals / 'fixtures.sha256.json')
        self.assertTrue(manifest['synthetic_only'])
        actual = {p.relative_to(self.evals / 'fixtures').as_posix(): sha(p) for p in sorted((self.evals / 'fixtures').rglob('*')) if p.is_file()}
        self.assertEqual(actual, manifest['files'])
        for case in read(self.evals / 'cases.json')['guided']:
            self.assertTrue((self.evals / 'fixtures' / case['fixture']).is_dir())

    def test_discovery_shape_matches_host(self):
        self.validator('schemas/tools/discovery-candidates.schema.json', '#/$defs/workbenchRecordDiscoveryCandidatesInput').validate(self.example('discovery'))

    def test_discovery_cannot_invent_completed_finding(self):
        validator = self.validator('schemas/tools/discovery-candidates.schema.json', '#/$defs/workbenchRecordDiscoveryCandidatesInput')
        for field in ('findingId', 'severity', 'fingerprints'):
            bad = self.example('discovery')
            bad['candidates'][0][field] = 'invented'
            self.assertFalse(validator.is_valid(bad), field)

    def test_validation_shape_and_states_match_host(self):
        validator = self.validator('schemas/tools/candidate-validations.schema.json')
        original = self.example('validation')
        validator.validate(original)
        for state in ('reportable', 'suppressed', 'not_applicable', 'deferred'):
            row = copy.deepcopy(original)
            row['validations'][0]['validation']['disposition'] = state
            validator.validate(row)
        row = copy.deepcopy(original)
        row['validations'][0]['validation']['disposition'] = 'confirmed'
        self.assertFalse(validator.is_valid(row))

    def test_semantic_draft_matches_host(self):
        self.validator('schemas/tools/scan-draft.schema.json').validate(self.example('scan-draft'))

    def test_semantic_draft_rejects_host_owned_fields(self):
        validator = self.validator('schemas/tools/scan-draft.schema.json')
        for field in ('findingId', 'occurrenceId', 'fingerprints'):
            bad = self.example('scan-draft')
            bad['findings'][0][field] = 'invented'
            self.assertFalse(validator.is_valid(bad), field)
        for field in ('inventoryStrategy', 'receiptRefs', 'scanId'):
            bad = self.example('scan-draft')
            bad['reviewState'][field] = 'invented'
            self.assertFalse(validator.is_valid(bad), field)

    def test_native_severity_and_source_locations_are_not_standalone_fields(self):
        validator = self.validator('schemas/tools/scan-draft.schema.json')
        for severity in ('Very High', 'Critical', None):
            bad = self.example('scan-draft')
            bad['findings'][0]['severity']['level'] = severity
            self.assertFalse(validator.is_valid(bad))
        for path in ('/tmp/source.py', '../source.py', 'C:\\source.py'):
            bad = self.example('scan-draft')
            bad['findings'][0]['locations'][0]['path'] = path
            self.assertFalse(validator.is_valid(bad))

    def test_draft_cannot_claim_canonical_document(self):
        self.assertFalse(self.validator('schemas/findings.schema.json').is_valid(self.example('scan-draft')))

    def test_native_binding_preserves_separate_severity(self):
        schema = read(self.skill / 'assets/report.schema.json')
        validator = Draft202012Validator({'$defs': schema['$defs'], '$ref': '#/$defs/native_finding'})
        binding = {'source_artifact': 'verified/findings.json', 'finding_id': 'saved-fixture-id', 'rule_id': 'improper-certificate-validation.records-client', 'severity': 'informational', 'confidence': 'medium'}
        validator.validate(binding)
        for field in ('source_artifact', 'finding_id', 'severity'):
            bad = dict(binding)
            del bad[field]
            self.assertFalse(validator.is_valid(bad))
        binding['severity'] = 'Very High'
        self.assertFalse(validator.is_valid(binding))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--proposal', type=Path, required=True)
    parser.add_argument('--host-plugin', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--verify-reviewed-source', action='store_true', help='Require the recorded public source hashes for exact-revision reproduction')
    args = parser.parse_args()
    HostFit.host = args.host_plugin.resolve()
    HostFit.skill = args.proposal / 'plugins/codex-security/skills/encryption-pqc-audit'
    HostFit.evals = args.proposal / 'evals/encryption-pqc-audit/host-integration'
    HostFit.verify_reviewed_source = args.verify_reviewed_source
    resources = []
    for path in sorted((HostFit.host / 'schemas').rglob('*.json')):
        schema = read(path)
        if '$id' in schema:
            resources.append((schema['$id'], Resource.from_contents(schema, default_specification=DRAFT202012)))
    HostFit.registry = Registry().with_resources(resources)
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(HostFit))
    reviewed = read(HostFit.skill / 'references/codex-security-compatibility.json')['compatibility_target']
    drift = [name for name, entry in reviewed['files'].items() if not (HostFit.host / name).is_file() or sha(HostFit.host / name) != entry['sha256']]
    receipt = {'tests': result.testsRun, 'failures': len(result.failures), 'errors': len(result.errors), 'skipped': len(result.skipped), 'host_version': read(HostFit.host / '.codex-plugin/plugin.json')['version'], 'reviewed_revision': reviewed['revision'], 'reviewed_source_drift': drift, 'schema_registry_resources': len(resources), 'network_used': False, 'host_tools_invoked': False, 'upstream_ci_run': False, 'synthetic_only': True}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open('x') as output:
        json.dump(receipt, output, indent=2)
        output.write('\n')
    raise SystemExit(not result.wasSuccessful())


if __name__ == '__main__':
    main()

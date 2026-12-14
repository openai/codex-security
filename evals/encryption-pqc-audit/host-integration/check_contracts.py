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
    return json.loads(path.read_text(encoding='utf-8'))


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

    def test_offline_citation_needs_a_publication_but_no_fetch(self):
        schema = read(self.skill / 'assets/report.schema.json')
        validator = Draft202012Validator(schema['properties']['guidance'])
        citation = {
            'catalog_id': 'FIPS 203', 'url': 'https://csrc.nist.gov/pubs/fips/203/final',
            'revision': '2024', 'publication_status': 'final', 'authority_type': 'standard',
            'published_at': '2024-08-13', 'retrieved_at': None, 'scope': 'ML-KEM',
            'applicability': 'Key establishment', 'currency_status': 'Offline. Check errata.',
        }
        validator.validate([citation])
        self.assertFalse(validator.is_valid([dict(citation, retrieved_at=123)]))
        self.assertFalse(validator.is_valid([dict(citation, catalog_id=203)]))
        for field in ('catalog_id', 'url', 'retrieved_at', 'applicability', 'currency_status'):
            with self.subTest(field=field):
                self.assertFalse(validator.is_valid([{k: v for k, v in citation.items() if k != field}]))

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

    def test_report_references_a_host_occurrence_without_regrading(self):
        schema = read(self.skill / 'assets/report.schema.json')
        validator = Draft202012Validator({'$defs': schema['$defs'], '$ref': '#/$defs/native_finding'})
        document = read(self.host / 'examples/completed-scan/findings.json')
        self.validator('schemas/findings.schema.json').validate(document)
        finding = document['findings'][0]
        binding = {
            'scanId': document['scanId'],
            'findingId': finding['findingId'],
            'occurrenceId': finding['occurrenceId'],
        }
        validator.validate(binding)
        for field in binding:
            bad = dict(binding)
            del bad[field]
            self.assertFalse(validator.is_valid(bad))
        self.assertFalse(validator.is_valid(dict(binding, findingId='draft')))
        self.assertFalse(validator.is_valid(dict(binding, severity='high')))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--proposal', type=Path, required=True)
    parser.add_argument('--host-plugin', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    HostFit.host = args.host_plugin.resolve()
    HostFit.skill = args.proposal / 'plugins/codex-security/skills/encryption-pqc-audit'
    HostFit.evals = args.proposal / 'evals/encryption-pqc-audit/host-integration'
    resources = []
    inputs = {'report.schema.json': sha(HostFit.skill / 'assets/report.schema.json')}
    for path in sorted((HostFit.host / 'schemas').rglob('*.json')):
        schema = read(path)
        inputs[path.relative_to(HostFit.host).as_posix()] = sha(path)
        if '$id' in schema:
            resources.append((schema['$id'], Resource.from_contents(schema, default_specification=DRAFT202012)))
    HostFit.registry = Registry().with_resources(resources)
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(HostFit))
    receipt = {
        'tests': result.testsRun, 'failures': len(result.failures),
        'errors': len(result.errors), 'skipped': len(result.skipped),
        'host_version': read(HostFit.host / '.codex-plugin/plugin.json')['version'],
        'schema_sha256': inputs, 'schema_registry_resources': len(resources),
        'network_used': False, 'host_tools_invoked': False, 'upstream_ci_run': False,
        'synthetic_only': True,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open('x') as output:
        json.dump(receipt, output, indent=2)
        output.write('\n')
    raise SystemExit(not result.wasSuccessful())


if __name__ == '__main__':
    main()

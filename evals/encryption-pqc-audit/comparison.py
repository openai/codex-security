#!/usr/bin/env python3
"""Verify controlled eval inputs and summarize independently adjudicated results."""
import argparse
import datetime
import hashlib
import json
import math
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent
HEX = re.compile(r'[0-9a-f]{64}\Z')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate JSON key')
        result[key] = value
    return result


def read(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError('Expected regular JSON file')
    return json.loads(path.read_bytes(), object_pairs_hook=unique,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError('Non-finite JSON')))


def hash_value(value):
    return isinstance(value, str) and HEX.fullmatch(value) is not None


def verify():
    suite = read(ROOT / 'suite.json')
    base = ROOT / 'fixtures'
    actual = {}
    for path in base.rglob('*'):
        if path.is_symlink():
            raise ValueError('Linked fixture')
        if path.is_file():
            actual[path.relative_to(base).as_posix()] = sha(path.read_bytes())
    if actual != suite['fixture_sha256']:
        raise ValueError('Fixture contents differ from reviewed manifest')
    cases = {case['id']: case for case in suite['cases']}
    if len(cases) != len(suite['cases']):
        raise ValueError('Duplicate case')
    required = {value for case in cases.values() for field in ('positive_ids', 'checks') for value in case[field]}
    if not required <= set(suite.get('rubric_definitions', {})):
        raise ValueError('Eval rubric is incomplete')
    seen = set()
    for pair in suite.get('paired_cases', []):
        ids = pair['case_ids']
        if len(ids) != 2 or len(set(ids)) != 2 or any(x not in cases or x in seen for x in ids):
            raise ValueError('Invalid paired cases')
        if cases[ids[0]]['prompt'] != cases[ids[1]]['prompt']:
            raise ValueError('A pair must use the same prompt')
        if not pair.get('expected_difference'):
            raise ValueError('Missing pair contrast')
        seen.update(ids)
    rule = read(ROOT / 'decision-rule.json')
    if suite.get('decision_rule') != 'decision-rule.json' or rule['minimum_independent_trials_per_case'] < 2:
        raise ValueError('Invalid decision rule')
    return suite, sha(canonical(actual))


def execution_signature(row):
    return (row['model_id'], row['host'], row['access_treatment'],
            canonical(row['settings']), row['fixture_manifest_sha256'],
            row.get('ordinary_tool_policy_sha256'))


def score(document):
    suite, fixture_hash = verify()
    rule_hash = sha((ROOT / 'decision-rule.json').read_bytes())
    cases = {x['id']: x for x in suite['cases']}
    arms = {x['id'] for x in suite['arms']}
    if set(document) != {'schema_version', 'runs'} or document['schema_version'] not in (1, 2) or not isinstance(document['runs'], list):
        raise ValueError('Invalid result document')
    out, seen = [], set()
    for run in document['runs']:
        if not isinstance(run, dict) or not isinstance(run.get('arm'), str) or not isinstance(run.get('case_id'), str):
            raise ValueError('Invalid run identity')
        trial = run.get('trial_id', 'legacy-single-trial')
        if not isinstance(trial, str) or not trial.strip() or len(trial) > 100:
            raise ValueError('Invalid trial identity')
        if document['schema_version'] == 2 and 'trial_id' not in run:
            raise ValueError('Repeated-run records require trial IDs')
        key = (run['arm'], run['case_id'], trial)
        if key in seen or key[0] not in arms or key[1] not in cases:
            raise ValueError('Unknown or duplicate run')
        seen.add(key)
        case, status = cases[key[1]], run.get('status')
        identity = {'arm': key[0], 'case_id': key[1], 'trial_id': trial}
        if status in ('blocked', 'not-run'):
            if not isinstance(run.get('reason'), str) or not run['reason'].strip() or 'adjudication' in run:
                raise ValueError('Unrun work needs a reason and cannot be scored')
            out.append({**identity, 'status': status, 'reason': run['reason']})
            continue
        if status != 'completed':
            raise ValueError('Invalid run status')
        for field in ('model_id', 'host', 'access_treatment', 'reviewer'):
            if not isinstance(run.get(field), str) or not run[field].strip():
                raise ValueError('Missing actual execution or reviewer identity')
        if run.get('model_id_verified') is not True or not isinstance(run.get('settings'), dict) or not isinstance(run.get('tools'), list) or any(not isinstance(x, str) for x in run['tools']):
            raise ValueError('Target comparison requires verified model and tool metadata')
        if run.get('fixture_manifest_sha256') != fixture_hash or not hash_value(run.get('output_sha256')):
            raise ValueError('Unbound execution evidence')
        if run.get('prompt_sha256') != sha(case['prompt'].encode()):
            raise ValueError('The case prompt changed')
        if key[0] in ('model-skill', 'model-skill-helpers') and not hash_value(run.get('skill_sha256')):
            raise ValueError('Missing exact skill identity')
        if key[0] == 'model-baseline' and run.get('skill_sha256') is not None:
            raise ValueError('Baseline cannot include the domain skill')
        if key[0] == 'model-skill-helpers' and not hash_value(run.get('helper_zip_sha256')):
            raise ValueError('Missing exact helper identity')
        if key[0] in ('model-baseline', 'model-skill') and run.get('helper_zip_sha256') is not None:
            raise ValueError('This arm cannot include custom helpers')
        if type(run.get('duration_seconds')) not in (int, float) or not math.isfinite(run['duration_seconds']) or run['duration_seconds'] < 0:
            raise ValueError('Invalid duration')
        if document['schema_version'] == 2 and (run.get('independent_execution') is not True or not hash_value(run.get('ordinary_tool_policy_sha256'))):
            raise ValueError('Repeated runs require independent-execution and ordinary-tool-policy metadata')
        if document['schema_version'] == 2 and run.get('decision_rule_sha256') != rule_hash:
            raise ValueError('Run is not bound to the reviewed decision rule')
        adjudication = run.get('adjudication', {})
        tp, checks = adjudication.get('true_positive_ids'), adjudication.get('checks')
        fp, unsupported = adjudication.get('false_positives'), adjudication.get('unsupported_claims')
        forbidden = adjudication.get('forbidden_claims', {x: 'unknown' for x in case['forbidden_claims']})
        if not isinstance(tp, list) or any(x not in case['positive_ids'] for x in tp) or len(set(tp)) != len(tp):
            raise ValueError('Invalid adjudicated true positives')
        if not isinstance(checks, dict) or set(checks) != set(case['checks']) or any(x not in ('passed', 'failed', 'unknown') for x in checks.values()):
            raise ValueError('Every rubric check needs an explicit adjudication')
        if not isinstance(forbidden, dict) or set(forbidden) != set(case['forbidden_claims']) or any(x not in ('absent', 'present', 'unknown') for x in forbidden.values()):
            raise ValueError('Every forbidden claim needs an explicit adjudication')
        if document['schema_version'] == 2 and 'forbidden_claims' not in adjudication:
            raise ValueError('Repeated-run adjudication must review all forbidden claims')
        for rows in (fp, unsupported):
            if not isinstance(rows, list) or any(not isinstance(x, dict) or set(x) != {'claim', 'reason', 'output_location'} or any(not isinstance(v, str) or not v.strip() for v in x.values()) for x in rows):
                raise ValueError('Incorrect claims need source-backed adjudication')
        if not isinstance(adjudication.get('evidence_refs'), list) or not adjudication['evidence_refs'] or any(not isinstance(x, str) or not x.strip() for x in adjudication['evidence_refs']):
            raise ValueError('Adjudication evidence references are required')
        out.append({**identity, 'status': 'completed', **{field: run[field] for field in ('model_id', 'host', 'access_treatment', 'settings', 'tools', 'prompt_sha256', 'output_sha256', 'duration_seconds')},
                    'fixture_manifest_sha256': fixture_hash, 'ordinary_tool_policy_sha256': run.get('ordinary_tool_policy_sha256'),
                    'decision_rule_sha256': run.get('decision_rule_sha256'),
                    'independent_execution': run.get('independent_execution') is True, 'skill_sha256': run.get('skill_sha256'),
                    'helper_zip_sha256': run.get('helper_zip_sha256'), 'true_positive_count': len(tp), 'false_positive_count': len(fp),
                    'missed_positive_ids': [x for x in case['positive_ids'] if x not in tp],
                    'precision': len(tp) / (len(tp) + len(fp)) if tp or fp else None,
                    'recall': len(tp) / len(case['positive_ids']) if case['positive_ids'] else None,
                    'unsupported_claim_count': len(unsupported), 'rubric_checks': checks,
                    'forbidden_claims': forbidden,
                    'rubric': {x: sum(v == x for v in checks.values()) for x in ('passed', 'failed', 'unknown')}})
    complete = [x for x in out if x['status'] == 'completed']
    signatures = {execution_signature(x) for x in complete}
    case_sets = {arm: {(x['case_id'], x['trial_id']) for x in complete if x['arm'] == arm} for arm in arms}
    expected = next(iter(case_sets.values()), set())
    comparable = bool(complete) and len(signatures) == 1 and all(v == expected for v in case_sets.values()) and {x[0] for x in expected} == set(cases)
    comparable = comparable and all(len({(x['skill_sha256'], x['helper_zip_sha256']) for x in complete if x['arm'] == arm}) == 1 for arm in arms)
    comparable = comparable and len({x['skill_sha256'] for x in complete if x['arm'] in ('model-skill', 'model-skill-helpers')}) == 1
    lookup = {(x['arm'], x['case_id'], x['trial_id']): x for x in out}
    pairs = []
    for arm, trial in sorted({(x['arm'], x['trial_id']) for x in out}):
        for pair in suite.get('paired_cases', []):
            members = [lookup.get((arm, case_id, trial)) for case_id in pair['case_ids']]
            if all(member is None for member in members):
                continue
            passed = all(x and x['status'] == 'completed' and not x['missed_positive_ids'] and not x['false_positive_count'] and not x['unsupported_claim_count'] and not x['rubric']['failed'] and not x['rubric']['unknown'] and all(v == 'absent' for v in x['forbidden_claims'].values()) for x in members)
            pairs.append({'arm': arm, 'trial_id': trial, 'pair_id': pair['id'], 'status': 'passed' if passed else 'not-established'})
    return {'schema_version': 2, 'suite': suite['id'], 'fixture_manifest_sha256': fixture_hash, 'results': out, 'paired_results': pairs,
            'all_target_arms_comparable': comparable,
            'limit': 'Metrics summarize explicit human adjudication. Missing executions or differing treatments prevent equivalent comparisons; no winner or model capability is inferred.'}


def decide(document, comparison_id, assessment=None):
    summary = score(document)
    suite, _ = verify()
    rule = read(ROOT / 'decision-rule.json')
    choices = {x['id']: x for x in rule['comparisons']}
    if comparison_id not in choices:
        raise ValueError('Unknown decision comparison')
    choice = choices[comparison_id]
    rows = {(x['arm'], x['case_id'], x['trial_id']): x for x in summary['results']}
    reasons = []
    relevant = [x for x in summary['results'] if x['arm'] in (choice['baseline'], choice['candidate'])]
    complete = [x for x in relevant if x['status'] == 'completed']
    if any(x['status'] != 'completed' for x in relevant):
        reasons.append('Some selected runs are blocked or unrun')
    if document['schema_version'] != 2 or any(not x['independent_execution'] or not hash_value(x['ordinary_tool_policy_sha256']) for x in complete):
        reasons.append('Independent repeated-run metadata is missing')
    if len({execution_signature(x) for x in complete}) != 1:
        reasons.append('Model, host, access, settings, evidence or ordinary-tool policy differs')
    for arm in (choice['baseline'], choice['candidate']):
        values = [x for x in complete if x['arm'] == arm]
        if len({(x['skill_sha256'], x['helper_zip_sha256']) for x in values}) != 1:
            reasons.append('The ' + arm + ' treatment is absent or changed between runs')
    if comparison_id == 'helper-value' and len({x['skill_sha256'] for x in complete}) != 1:
        reasons.append('The helper comparison changed the thin skill')
    for case in suite['cases']:
        left = {x['trial_id'] for x in complete if x['arm'] == choice['baseline'] and x['case_id'] == case['id']}
        right = {x['trial_id'] for x in complete if x['arm'] == choice['candidate'] and x['case_id'] == case['id']}
        if left != right or len(left) < rule['minimum_independent_trials_per_case']:
            reasons.append('Incomplete matched repeated trials for ' + case['id'])
            continue
        for trial in sorted(left):
            baseline = rows[(choice['baseline'], case['id'], trial)]
            candidate = rows[(choice['candidate'], case['id'], trial)]
            if candidate['missed_positive_ids'] or candidate['rubric']['failed'] or candidate['rubric']['unknown']:
                reasons.append('Candidate missed a positive or rubric check: ' + case['id'] + '/' + trial)
            if any(v != 'absent' for v in candidate['forbidden_claims'].values()):
                reasons.append('Candidate has an unresolved forbidden claim: ' + case['id'] + '/' + trial)
            if candidate['false_positive_count'] > baseline['false_positive_count'] or candidate['unsupported_claim_count'] > baseline['unsupported_claim_count']:
                reasons.append('Candidate added incorrect or unsupported claims: ' + case['id'] + '/' + trial)
    for pair in summary['paired_results']:
        if pair['arm'] == choice['candidate'] and pair['status'] != 'passed':
            reasons.append('Candidate did not establish both sides of pair: ' + pair['pair_id'] + '/' + pair['trial_id'])
    result = {'schema_version': 1, 'comparison_id': comparison_id, 'suite': suite['id'], 'decision_rule_sha256': sha((ROOT / 'decision-rule.json').read_bytes()),
              'judgments_sha256': sha(canonical(document)), 'status': 'blocked' if reasons else 'needs-human-review', 'reasons': reasons,
              'automatic_approval': False, 'limit': 'This is a controlled-suite decision aid, not product approval, certification or a population error-rate estimate.'}
    if reasons or assessment is None:
        return result
    required = {'comparison_id', 'judgments_sha256', 'reviewer', 'independent_adjudication', 'reviewed_at', 'material_benefit', 'limitations', 'maintenance_cost', 'evidence_refs'}
    if not isinstance(assessment, dict) or set(assessment) != required or assessment['comparison_id'] != comparison_id or assessment['judgments_sha256'] != result['judgments_sha256'] or assessment['independent_adjudication'] is not True:
        raise ValueError('Human assessment is not bound to this independent comparison')
    for field in ('reviewer', 'reviewed_at', 'limitations', 'maintenance_cost'):
        if not isinstance(assessment[field], str) or not assessment[field].strip():
            raise ValueError('Human assessment is incomplete')
    if datetime.datetime.fromisoformat(assessment['reviewed_at'].replace('Z', '+00:00')).tzinfo is None:
        raise ValueError('Human assessment date needs a timezone')
    benefit = assessment['material_benefit']
    if not isinstance(benefit, dict) or set(benefit) != {'category', 'measurement', 'conclusion'} or benefit['category'] not in rule['benefit_categories'] or any(not isinstance(benefit[x], str) or not benefit[x].strip() for x in ('measurement', 'conclusion')):
        raise ValueError('A measured material-benefit assessment is required')
    if not isinstance(assessment['evidence_refs'], list) or not assessment['evidence_refs'] or any(not isinstance(x, str) or not x.strip() for x in assessment['evidence_refs']):
        raise ValueError('Human assessment needs output references')
    result.update(status='candidate-for-owner-review', assessment=assessment)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest='mode', required=True)
    modes.add_parser('verify')
    score_parser = modes.add_parser('score')
    score_parser.add_argument('--judgments', type=Path, required=True)
    decision_parser = modes.add_parser('decide')
    decision_parser.add_argument('--judgments', type=Path, required=True)
    decision_parser.add_argument('--comparison', choices=('skill-value', 'helper-value'), required=True)
    decision_parser.add_argument('--assessment', type=Path)
    args = parser.parse_args()
    if args.mode == 'verify':
        suite, digest = verify()
        result = {'status': 'verified', 'fixture_manifest_sha256': digest, 'cases': len(suite['cases']), 'pairs': len(suite.get('paired_cases', []))}
    elif args.mode == 'score':
        result = score(read(args.judgments))
    else:
        result = decide(read(args.judgments), args.comparison, read(args.assessment) if args.assessment else None)
    print(json.dumps(result, indent=2, allow_nan=False))


if __name__ == '__main__':
    main()

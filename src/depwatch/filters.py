from collections import defaultdict
from http.client import HTTPException

from . import osv
from .progress import progress


def filter_findings(report, types, severities):
    findings = report['findings']
    report['filters'] = {
        'types': sorted(set(types)),
        'severities': sorted(set(severities)),
        'total': len(findings),
        'malware': sum(f['type'] == 'malware' for f in findings),
    }
    if types:
        findings = [f for f in findings if f['type'] in types]
    if severities:
        # Keep occurrence order in the report, but only load one detail document at a time.
        groups = defaultdict(list)
        for finding in findings:
            groups[finding['id']].append(finding)
        for identifier, occurrences in groups.items():
            try:
                detail = osv.advisory_detail(identifier)
                ratings = {}
                for f in occurrences:
                    key = (f['ecosystem'], f['package'])
                    if key not in ratings:
                        ratings[key] = osv.severity(detail, *key)
                    f['severity'] = ratings[key]
            except (ValueError, OSError, HTTPException, RecursionError) as exc:
                message = (
                    f'❌  Cannot determine OSV severity for {identifier} ({type(exc).__name__}).'
                )
                report['errors'].append({'project': None, 'id': identifier, 'message': message})
                report['coverage']['complete'] = False
                progress('%s', message)
        findings = [f for f in findings if f.get('severity') in severities]
    report['findings'] = findings

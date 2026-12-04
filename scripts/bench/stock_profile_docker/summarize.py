#!/usr/bin/env python3
"""Flatten all complete benchmark reports and calculate the documented medians."""
import csv
import json
import pathlib
import statistics
import sys

if len(sys.argv) != 2:
    raise SystemExit('usage: summarize.py OUTPUT_DIR')
root = pathlib.Path(sys.argv[1]).resolve(strict=True)
records = {}
for path in (root / 'results').glob('*.json'):
    profile, concurrency, rep = path.stem.rsplit('-', 2)
    records[profile, int(concurrency), int(rep)] = json.loads(path.read_text())

stage_fields = ['profile', 'rep', 'concurrency', 'stage', 'startup_ms', 'reload_activation_ms',
                'current_bytes', 'peak_bytes', 'anon_bytes', 'file_bytes', 'disk_read_bytes', 'major_faults']
pass_fields = ['profile', 'rep', 'concurrency', 'phase', 'requests', 'elapsed_ns', 'per_second', 'p95_ns',
               'activation_observed', 'requests_before_reload', 'requests_at_activation']
with (root / 'results/stock-profile-docker-stages.csv').open('w', newline='') as fs, \
        (root / 'results/stock-profile-docker-passes.csv').open('w', newline='') as fp:
    stages = csv.DictWriter(fs, stage_fields)
    passes = csv.DictWriter(fp, pass_fields)
    stages.writeheader()
    passes.writeheader()
    for (profile, concurrency, rep), report in sorted(records.items()):
        profile = 'official' if profile == 'full' else profile
        common = {'profile': profile, 'rep': rep, 'concurrency': concurrency}
        for name, row in sorted(report['stages'].items()):
            stages.writerow(common | {'stage': name, 'startup_ms': report['startup_ms'],
                            'reload_activation_ms': report.get('reload_activation_ms', '')} | row)
        for name, row in sorted(report['passes'].items()):
            passes.writerow(common | {'phase': name} | row)

med = statistics.median
mib = 2**20
for concurrency in (1, 4):
    rows = [record for (profile, cc, rep), record in records.items() if profile == 'full' and cc == concurrency]
    if not rows:
        continue
    print(f'\nOfficial, concurrency {concurrency}, {len(rows)} repetitions:')
    print(f'Startup (s) {med(r["startup_ms"] for r in rows)/1000:.2f}; reload (s) '
          f'{med(r["reload_activation_ms"] for r in rows)/1000:.2f}')
    print('Stages: current, anon, file, peak, cumulative reads (MiB), major faults')
    for phase in ('ready', 'cold_active_peak', 'warm_idle', 'reload_active_peak', 'reload_window_peak', 'reload_activation'):
        stats = [r['stages'][phase] for r in rows]
        values = [med(s[k] for s in stats)/mib for k in ('current_bytes', 'anon_bytes', 'file_bytes', 'peak_bytes', 'disk_read_bytes')]
        print(phase, *(f'{v:.1f}' for v in values), f'{med(s["major_faults"] for s in stats):.0f}')
    print('Passes: files/s p95_ms')
    for phase in ('cold', 'warm', 'reload'):
        print(phase, f'{med(r["passes"][phase]["per_second"] for r in rows):.1f}',
              f'{med(r["passes"][phase]["p95_ns"] for r in rows)/1e6:.2f}')
    print('Activation completed requests', [r['passes']['reload']['requests_at_activation'] for r in rows])
    print('Reload issued completed requests', [r['passes']['reload']['requests_before_reload'] for r in rows])

profiles = ['all', 'base', 'omit-logical', 'omit-section', 'omit-whole', 'omit-body', 'omit-other']
ready = {profile: {rep: row['stages']['ready'] for (p, c, rep), row in records.items() if p == profile}
         for profile in profiles}
if ready['all']:
    print('\nDiagnostic ready measurements (MiB):')
    for profile in profiles:
        if ready[profile]:
            rows = ready[profile].values()
            print(profile, f'n={len(rows)}', *(f'{med(r[k] for r in rows)/mib:.1f}' for k in
                  ('current_bytes', 'anon_bytes', 'file_bytes', 'peak_bytes')))
    print('Omissions: anon difference, paired min-max, file difference, total difference (MiB)')
    for profile in profiles[2:]:
        if len(ready[profile]) != 3 or len(ready['all']) != 3:
            continue
        diffs = [(ready['all'][rep]['anon_bytes']-ready[profile][rep]['anon_bytes'])/mib for rep in (1, 2, 3)]
        values = [(med(r[k] for r in ready['all'].values())-med(r[k] for r in ready[profile].values()))/mib
                  for k in ('anon_bytes', 'file_bytes', 'current_bytes')]
        print(profile, f'{values[0]:.1f}', f'{min(diffs):.1f}–{max(diffs):.1f}',
              f'{values[1]:.1f}', f'{values[2]:.1f}')

paired = {profile: {rep: record for (p, c, rep), record in records.items() if p == profile}
          for profile in ('ready-stock', 'ready-barnacle')}
if any(paired.values()):
    expected = {1, 2, 3}
    if all(set(rows) == expected for rows in paired.values()):
        print('\nPaired readiness measurements (MiB, startup seconds):')
        print('Engine, repetitions, current, anon, file, peak, startup')
        for profile, trials in paired.items():
            rows = trials.values()
            stats = [row['stages']['ready'] for row in rows]
            values = [med(s[k] for s in stats)/mib for k in ('current_bytes', 'anon_bytes', 'file_bytes', 'peak_bytes')]
            print(profile, len(rows), *(f'{v:.1f}' for v in values), f'{med(r["startup_ms"] for r in rows)/1000:.3f}')
    else:
        print('\nPaired readiness comparison incomplete; medians not reported.')
        for profile, rows in paired.items():
            print(profile, 'missing repetitions', sorted(expected - set(rows)),
                  'unexpected repetitions', sorted(set(rows) - expected))

idle = {profile: {rep: record for (p, c, rep), record in records.items() if p == profile}
        for profile in ('idle-stock', 'idle-barnacle')}
if any(idle.values()):
    expected = {1, 2, 3}
    if all(set(rows) == expected for rows in idle.values()):
        print('\nPaired idle reload measurements (MiB, seconds):')
        for profile, trials in idle.items():
            rows = trials.values()
            print(profile, f'startup={med(r["startup_ms"] for r in rows)/1000:.3f}',
                  f'activation={med(r["reload_activation_ms"] for r in rows)/1000:.3f}')
            print('Stage, current, anon, file, lifetime peak')
            for stage in ('ready', 'reload_begin', 'reload_active_peak', 'reload_activation', 'reload_settled'):
                stats = [r['stages'][stage] for r in rows]
                values = [med(s[k] for s in stats)/mib for k in ('current_bytes', 'anon_bytes', 'file_bytes', 'peak_bytes')]
                print(stage, *(f'{v:.1f}' for v in values))
    else:
        print('\nPaired idle reload comparison incomplete; medians not reported.')
        for profile, rows in idle.items():
            print(profile, 'missing repetitions', sorted(expected - set(rows)),
                  'unexpected repetitions', sorted(set(rows) - expected))

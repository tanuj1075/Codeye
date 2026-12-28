# Behavioural Drift Fingerprint (BDF) Algorithm

## Purpose
The Behavioural Drift Fingerprint (BDF) quantifies structural and behavioural divergence between a trusted **baseline** version of an application and an **observed** version or imported evidence set.

## Formula

$$\text{BDF Score} = \frac{\sum_{i=1}^{6} (D_i \times W_i)}{100}$$

Where $D_i \in [0, 100]$ is the normalized drift score for dimension $i$, and $W_i$ is the configured weight such that $\sum_{i=1}^{6} W_i = 100\%$.

## Default Six Dimensions

| Dimension | Default Weight | Primary Signals Evaluated |
|---|---:|---|
| File Integrity | 25% | Added, removed, or SHA-256-modified binaries/libraries and MIME mismatches |
| Startup / Persistence | 25% | Added or modified LaunchAgents, Run keys, systemd services, KeepAlive flags |
| Process Behaviour | 15% | Child shell invocations, daemon process anomalies, correlated process events |
| Network Indicators | 15% | Unlisted external IPs/domains, periodic outbound beacon indicators |
| Digital Signature | 10% | Certificate subject divergence, unsigned or revoked leaf certificates |
| Configuration Changes | 10% | Modified polling intervals, logging thresholds, or config files |

## Analytical Limitation
**BDF is NOT malware probability, a virus percentage, or conclusive proof of malicious behaviour.** Legitimate software upgrades can produce elevated BDF scores when new binaries or endpoints are introduced; analysts must review the underlying evidence and baseline change notes.

# Port Scan Playbook

## Description
A port scan probes a host for open ports to discover running services and potential entry points.

## Detection Signals
- Many connection attempts to different ports in a short time
- Very short connection duration (fast probes)
- High frequency from a single source IP
- Target often exposes SSH, database, or web admin ports

## Investigation Steps
1. Identify which ports were probed.
2. Check whether any probed service is exposed and vulnerable.
3. Correlate with previous activity from the same IP.

## Response Recommendations
- Block or rate-limit the source IP if scanning is persistent.
- Verify firewall rules only expose required ports.
- Review logs for any follow-up exploitation attempts.
# Authentication and remote-access triage

## Initial review

1. Establish the event timeline and confirm that alert timestamps use a
   consistent timezone.
2. Compare failed and successful authentication events for the same account,
   source address, and destination host.
3. Check whether the account owner or an approved maintenance window explains
   the activity.
4. Review endpoint and identity-provider telemetry around the same time range.
   Preserve original event records before making changes.

## If activity is not recognized

1. Escalate through the organization's incident-response process.
2. Ask the identity team to assess the account and follow its credential
   recovery procedure if compromise is confirmed.
3. Consider host isolation or network blocking only through approved controls,
   with analyst authorization and evidence of impact.
4. After containment, verify persistence indicators, remediate the confirmed
   cause, and monitor for recurrence.

## Evidence and uncertainty

Record which alert IDs support each assessment. Do not infer a successful
compromise from failed logons alone. If account ownership, host context, or
corroborating telemetry is missing, state that the evidence is insufficient.

This runbook is general guidance, not an instruction to execute a response
action automatically.

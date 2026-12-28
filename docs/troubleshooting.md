# Troubleshooting

## A tool call was denied that should be allowed

Check the policy decision inputs before editing rules: the exact tool name, arguments, caller identity, and environment. Most false denials come from a rule matching a broader pattern than intended, or arguments arriving in a different shape (nested object versus flat fields) than the policy expects. Log the matched rule with every denial so this is visible without guessing.

## A dangerous call was allowed

Confirm the policy was actually evaluated for that call path; bypasses usually happen where a new tool or transport was added without routing through the engine. Then check rule ordering: an early broad allow can shadow a later specific deny depending on evaluation semantics, so test deny rules against the exact call that slipped through.

## Policies behave differently between environments

Diff the loaded policy, not the file you think is deployed. Version or hash the policy bundle and include it in decision logs; otherwise staging and production can silently run different rules with identical-looking configuration.

## Writing a regression test for a policy bug

Capture the exact call that was mis-decided, with secrets redacted, and assert the expected decision. A policy fix without that case will regress the next time rules are reordered.

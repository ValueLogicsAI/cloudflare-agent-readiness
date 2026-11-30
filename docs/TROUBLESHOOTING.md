# Diagnostics and guided help

The scanner records HTTP status, numeric Cloudflare error codes, the operation and a recommended next action without retaining raw error messages. Interpret codes in the context of the exact endpoint; do not infer a root cause from HTTP status alone.

| Result | Possible causes, not a verified diagnosis | Read-only next action |
|---|---|---|
| 401 | Invalid, expired or inappropriate credential | Verify token type and validity in the dashboard |
| 403 | Missing read permission, account/zone scope, endpoint restrictions or access policy | Compare the intended endpoint and token policy; never add write permission for a read |
| 400 | Invalid parameters, unsupported request or account-specific restrictions | Compare endpoint documentation, pagination arguments and account eligibility |
| 429 | Rate limit | Stop and retry later within documented limits |
| Missing binding target | Incomplete inventory, different environment or unavailable resource | Reconcile against deployment configuration |
| Credential-like plain-text binding | Possible sensitive value stored as ordinary configuration | Inspect privately; use managed secrets if appropriate through an approved change |
| Access bypass | Intentional public access or unintended exception | Compare policy to intended access model before making changes |
| SSL off/flexible | Origin TLS may not be enforced | Review origin TLS and certificate readiness before changing settings |

## Official references

- [API permissions](https://developers.cloudflare.com/fundamentals/api/reference/permissions/)
- [Create API tokens](https://developers.cloudflare.com/fundamentals/api/get-started/create-token/)
- [Cloudflare API reference](https://developers.cloudflare.com/api/)
- [Workers secrets](https://developers.cloudflare.com/workers/configuration/secrets/)
- [Access policies](https://developers.cloudflare.com/cloudflare-one/access-controls/policies/)
- [SSL modes](https://developers.cloudflare.com/ssl/origin-configuration/ssl-modes/)
- [Cloudflare support](https://developers.cloudflare.com/support/)

## Support and education

Use the redacted findings export for guided troubleshooting after checking it for sensitive information. Ask for explanations and source links, not automatic changes. A read-only check cannot prove preview upload authorization, recovery readiness or runtime parity.

GPT-Trainer assistance and Substack tutorials are planned; no verified destinations or live integrations are available in this release. [Real ROI AI Agent](https://realroiagent.com/) is the product entry point.

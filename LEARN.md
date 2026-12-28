# Learn: phase 1

Each part has two explanations. The five interview questions are at the end.

## 1. Characterisation tests and snapshot tests
**Engineer:** A characterisation test records what the code does now, right or wrong. Here it replays 6,846 SQL statements and compares each decision with a committed file. A snapshot test records structured output: every verdict and audit record of a scenario, with times and ids removed. Then you can change the code and see each behaviour change.

**Age 5:** You take a photo of your toy castle. After you play, you compare the castle with the photo. You see each brick that moved.

## 2. The bypasses
**Engineer:** The policy walks a syntax tree. It skipped every table name that matched a CTE name, without SQL scope rules. It exempted every output alias from the column allowlist. PostgreSQL resolves names by scope, so the checker and the database disagreed. The fix applies the same scope rules and refuses what it cannot prove. Three review rounds were necessary.

**Age 5:** The guard did not check people who wore a "visitor" sticker. A thief made the same sticker. Now the guard checks who the person is, not the sticker.

## 3. Prompt injection and the threat model
**Engineer:** A model reads instructions and data in one channel, so you cannot make it reliably refuse injected text. You limit its authority instead: roles, one parsed statement, row caps, invariants, a breaker. The test set sends the SQL of a hijacked agent. It maps each case to an OWASP LLM risk. It also proves five harms that the proxy does not stop.

**Age 5:** A stranger can trick your robot helper. So the robot has no key to the knife drawer. It can still make a mess with the crayons.

## 4. TypeScript MCP client
**Engineer:** MCP is a JSON-RPC protocol between a client and a tool server. The client starts the server, then calls tools. `transaction()` maps one unit of work to one gatekeeper session. It commits only if every step was accepted. After a version conflict it runs the whole function again, because the old reads are stale.

**Age 5:** You ask for three books with one form. If one book is missing, you give back all of them and ask again.

## 5. OpenTelemetry
**Engineer:** A trace shows one request as nested spans. A metric counts and measures many requests. A log records one event. The library uses only the API, so it does almost nothing until the operator adds an exporter. SQL text stays out, because many people can read telemetry.

**Age 5:** A span is a diary page about one trip. A metric is the number of trips this week. A log is a short note: "door locked".

## 6. CI scans and the bill of materials
**Engineer:** Gitleaks searches the git history for secrets. `pip-audit` and `npm audit` compare dependency versions with known advisories. CodeQL follows data through the source code. An SBOM lists every component, so you can answer "do we ship this library?" quickly.

**Age 5:** Before lunch, you check that no one left a key on the table and that no food is bad. Then you write a list of the food.

## 7. Kubernetes, Helm and rollback
**Engineer:** A Deployment replaces pods gradually. With `maxUnavailable: 0`, Kubernetes keeps the old pod until the new pod is ready. The readiness probe runs `doctor`, which needs the database. A bad database URL never becomes ready, so users stay on the old pod. `helm rollback` restores the last good release. There is one replica, because a session is an open transaction in the memory of one process.

**Age 5:** You do not remove the old swing until the new swing can hold you. If the new one breaks, you still have the old one.

## Interview questions

1. **Why write characterisation tests before a fix?** They show exactly which decisions the fix changes. Without them, a security fix can silently change other behaviour.
2. **How did a CTE read a restricted table?** The checker ignored each table name equal to a CTE name. Inside the CTE body, SQL still reads the real table. The fix follows CTE visibility rules.
3. **Can this proxy stop prompt injection?** No. It limits what injected SQL can do. An allowed write inside the limits still happens, so keep database permissions small too.
4. **Why does the client retry the whole transaction after a conflict?** The values that it read are out of date. A retry of only the write uses old decisions.
5. **Why did the bad upgrade cause no outage?** The new pod failed its readiness check, and `maxUnavailable: 0` kept the old pod in service.

# Learn: phase 2 (authentication, a leak, and Azure)

Each part has a version for a five-year-old, then one for an AI engineer.

## The password at the door
**Five:** the toy cupboard now asks for a secret word. No word, no toys.

**Engineer:** `auth.py` is a small ASGI middleware in front of the whole MCP app. It compares a
bearer token with `hmac.compare_digest`, which takes the same time for a near miss as for a wild
guess. Only `GET /healthz` and `GET /readyz` pass without it. stdio needs none, because whoever
started the process is the caller.

**Why not Microsoft Entra ID?** It is the better answer for many users and teams, but it needs an app
registration, which many university tenants block, and this server has one agent identity. A
random token in Key Vault is the honest smallest step. Entra is the next one.

## The small key
**Five:** the guard gets a key to the toy box only, not to the whole house.

**Engineer:** `privileges.py` asks PostgreSQL what the current role can really do, and HTTP start-up
fails on superuser, role or database creation, table ownership, `CREATE` on the schema, powerful
built-in roles, or any access to a restricted table. The policy parser is wall one; this is wall two.

## The crayons nobody put back
**Five:** every child borrowed a crayon and kept it. Soon there were none left.

**Engineer:** `commit_session` never returned its pooled connection. A k6 run with 8 users showed
9 good transactions and then 73% failures. Unit tests never opened enough sessions to notice. Now a
session takes a connection when it has work and returns it at commit or rollback.

## The Azure pieces
| Piece | Five | Engineer | Why this one |
|---|---|---|---|
| Bicep | A drawing of the house before building it | Declarative templates for Azure resources | Native to Azure, no state file to protect. Terraform is the usual choice across several clouds |
| Container Apps | A helper who naps when nobody calls | Serverless containers that scale to zero | AKS costs money while idle and needs looking after. Functions suit short requests, not open sessions |
| PostgreSQL Flexible Server | The notebook, looked after for you | Managed Postgres, B1MS burstable | The code is PostgreSQL only |
| Key Vault + managed identity | A locked drawer that knows your face | Secrets read by identity, no password to fetch a password | Secrets stay out of the template outputs and the repository |
| OIDC | A day ticket instead of a house key | GitHub signs a short-lived token that Azure trusts for one environment | Nothing long-lived to leak |
| Log Analytics, Application Insights | The diary | Logs queried with KQL; traces over OTLP gRPC | Built in. Application Insights takes no OpenTelemetry metrics here |

## Interview questions, phase 2

1. **Why was anonymous access dangerous if the SQL policy is strict?** The policy limits what can be
   done, not who does it. A stranger could still make every allowed write.
2. **Why `compare_digest`?** A plain `==` can stop at the first wrong byte and leak timing.
3. **What does one token per server cost you?** Callers cannot be told apart. Per-caller identity
   means JWTs and binding each session to its subject.
4. **Why does the server refuse to start instead of warning?** A warning in a log is rarely read; a
   crash loop is noticed before any traffic arrives.
5. **Why did 205 passing tests miss the connection leak?** None held more sessions than the pool.
6. **Why `sslmode=verify-full` and not `require`?** `require` encrypts but does not check who is
   at the other end.
7. **Why at most one replica?** A session is a transaction and breaker state held in one process.
8. **What breaks when the app scales to zero?** Open sessions and local trace files are lost, so
   trace lines also go to Log Analytics.
9. **How does GitHub deploy without a secret?** The job asks for an OIDC token; Azure checks its
   issuer, audience and exact subject against a federated credential.
10. **Why is the database firewall a weak spot?** "Allow Azure services" admits any Azure resource.
    TLS, a random password and a small role protect it; a private network would be better.

## Your change (make this one yourself)

Add **token rotation**: let the server accept a current and a previous token, so the token can be
changed without stopping the agent. Touch `config.py` (read `GATEKEEPER_AUTH_TOKEN_PREVIOUS`),
`auth.py` (accept either, still with `compare_digest`) and `tests/test_auth.py` (old accepted, new
accepted, anything else 401). Write the failing test first. When someone asks "how would you rotate
this secret?", you will have done it.

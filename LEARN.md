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

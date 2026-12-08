# DISCLAIMER

**Read this before running ZeroSpecter against anything.**

## Authorised use only

ZeroSpecter is a security assessment tool. It sends HTTP requests and opens TCP connections
to hosts you point it at. Doing that without permission is illegal in most jurisdictions —
including under the Indian Information Technology Act, 2000 (sections 43 and 66), the US
Computer Fraud and Abuse Act, and the UK Computer Misuse Act.

You may use ZeroSpecter only when **at least one** of the following is true:

* you own the system, and you are testing your own infrastructure;
* you hold **written** authorisation from the system owner that defines the in-scope hosts,
  the permitted techniques and the testing window;
* you are working inside a lab, CTF or training environment whose rules explicitly permit
  active scanning.

The tool asks for confirmation, and non-interactive runs require `--yes` and
`--i-have-authorization`. Those flags are an acknowledgement, not a legal shield. Nothing in
this repository grants you permission to test any system.

## What the tool deliberately does not do

ZeroSpecter is built as a *detection* framework, not an exploitation framework. It does not
and will not:

* execute commands on the target, or extract files or database contents;
* bypass authentication, guess or brute-force credentials, or reuse stolen sessions;
* perform destructive, disruptive or denial-of-service testing;
* attempt privilege escalation, lateral movement or persistence;
* scan hosts outside the configured scope.

Injection checks send a single quote character, an arithmetic template expression or a
canary token, and look only for error text, an evaluated result or a reflection. No payload
is designed to modify state.

## No warranty

The software is provided "as is", without warranty of any kind, express or implied,
including but not limited to the warranties of merchantability, fitness for a particular
purpose and non-infringement. The authors are not liable for any claim, damage or other
liability arising from the use of the software or from the actions of anyone using it.

## Accuracy of results

Findings are observations, not verdicts:

* a `low` confidence finding is an **indicator** requiring manual verification;
* version-based CVE correlation is a **potential** exposure — the version banner is
  self-reported and unverified;
* an absent finding does **not** mean the target is secure. ZeroSpecter performs a bounded,
  non-exhaustive assessment with conservative limits, and many vulnerability classes
  (business logic, authenticated access control, client-side rendering, race conditions)
  are outside its scope.

Do not present a ZeroSpecter report as a certification, an audit opinion or a complete
vulnerability assessment.

## Data handling

Evidence strings are redacted automatically (API keys, tokens, JWTs, private keys,
passwords, URL credentials) and truncated. File contents are never stored. Reports,
history and logs are written under `~/.zerospecter/` on the machine running the scan — treat
them as sensitive documents, because they describe weaknesses in the target.

## Reporting vulnerabilities

If you find a vulnerability in a system you do not own, do not exploit it. Report it
privately to the system owner or to a coordinated disclosure programme. If you find a
defect in ZeroSpecter itself, report it to the maintainers with a reproduction that uses
only the bundled demo target.


---

ZeroSpecter is developed by **@VlP_12** (Telegram) — <https://t.me/VlP_12>
Source and issue tracker: <https://github.com/AlmunharifHamoudi/>

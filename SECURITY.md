# Security policy

Seal is a pre-release that has not been independently audited. Do not rely on it for legal or regulatory evidence yet.

## Report a vulnerability

Do not open a public issue. On GitHub, open the **Security** tab of this repository, then choose **Report a vulnerability**. The report is not public.

Please say:

- what an attacker can do, and what they need for it: a crafted proof, access to the log, control of a server;
- how to reproduce it, on which commit. A proof or a short script is ideal. Do not send the proof of a real file: it holds the salt of that file.

One person maintains this project in their free time. No response time is guaranteed, and there is no bug bounty. Say if you want to be credited.

## Supported versions

Only the latest commit of `main` is supported. There is no release yet.

## What counts

Above all, anything that makes a verifier (`seal verify`, `verifier/`, or the web page) say `VALID` when it should not:

- a file that is not the one that was sealed;
- a proof that the log did not sign, or a date that the anchors do not support;
- two verifiers that disagree on the same file, proof and key, apart from the differences listed below.

Also:

- a leak of a salt, a private key or the content of a file;
- a change to the log that `seal log check SIZE ROOT --key log.pub` misses, beyond the limits in the threat model;
- code run, or a file written outside its place, because of a crafted proof, key, log or server answer.

## Already known

The [threat model](README.md#threat-model) lists what Seal does not protect against. In particular:

- the owner of a log can sign any date: only an anchor limits this;
- the private key of a log is not encrypted on disk;
- the log server has no authentication and no TLS;
- the web page does not check anchors, and says so: a proof with a false anchor can be valid there, and refused by the two other verifiers;
- the web page refuses every unsigned proof, which the two others accept with `--allow-unsigned`;
- some bytes of an anchor, and the file name in a proof, are not authenticated, and Seal says so.

A flaw in a library that Seal uses (liboqs, blake3, `@noble/*`…) should be reported to that library. Tell us too if Seal makes it worse.

# Responsible research scope

This repository investigates a **real, previously exploited** three-CVE chain, originally documented by Proofpoint and Volexity. It is neither their original exploit kit nor a working reproduction of its browser-to-Windows compromise path.

The project contains no active exploitation, privilege escalation, process injection, reflective loading, remote targeting, credential collection, payload retrieval, or shellcode. All Windows instrumentation is read-only. The Sysmon collector is read-only. All detection logic operates on local files.

Use only machines you own or have permission to inspect. Run kernel/binary research in disposable, isolated VMs. Do not publish real tokens, usernames, command lines, hashes identifying private binaries, or raw enterprise logs without approval. Cite original reporters and distinguish observation from inference.

**Disclosures:** If new security vulnerabilities are discovered during analysis, coordinate with the affected vendor before publication.

# Infrastructure Qualification Checklist (NOT software-qualified)

These require separately authorized physical/administrative qualification and are NOT passed by software tests:
- Independent witness host and administrator (separate from qualification VM/hypervisor).
- Separate storage volume, backup credentials and signing key custody.
- Physical/host rollback resistance (VMware/vTPM snapshot tests).
- HSM/KMS custody of keys and root; trust-root activation ceremony.
- Private management network firewall and allowlisting.
- Witness availability/RPO/RTO and independent checkpoint custodian.
- Whole-witness backup/restore and hostile-root-admin response.

Software tests use disposable local credentials and simulate failures; they do not establish physical independence.

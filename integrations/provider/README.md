# Authorized provider path
source_audit.py is a bounded one-shot mutual TLS TCP peer-IP observation test.
It does not forge IP packets or validate a Paqet packet's outer address.
provider_relay is a loopback handoff to an externally provisioned service;
it does not implement that service. See PAQET-FA.md.

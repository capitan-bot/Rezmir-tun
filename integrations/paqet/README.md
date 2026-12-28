# Paqet bridge (external)
See PAQET-FA.md in repository root. No Paqet binary, source or private keys bundled.
The official Paqet client forwards a dedicated local TCP port to the server's
local Rezmir TLS listener. The core has no raw socket privileges.
The provider_relay carrier is a separate operator-provisioned TCP handoff.
Neither carrier has been tested with live WAN/raw packets here.

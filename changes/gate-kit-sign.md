### Security

- **`gate-bash` refuses `kit profile sign`, `kit policy sign` and `kit broker enforce` from an
  agent, and reads of kit's signing key.** The signature is what lets kit trust the profile scope
  and the policy, so the person signs, in their own terminal, as with `kit env switch prod`. kit's
  MCP tool `kit_run` applies the same check, and `kit agent-config` adds a Read deny rule for
  `~/.kit/identity.key`. The egress and fs gates now tell the agent to ask the person to re-sign.

### Security

- **`gate-bash` refuses `kit profile sign` and `kit policy sign` from an agent, and reads of kit's
  signing key.** The signature is what lets kit trust the profile scope and the policy, so the
  person signs, in their own terminal, as with `kit env switch prod`. The egress and fs gates now
  tell the agent to ask the person to re-sign.

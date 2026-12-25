# Quantum research module

The Shadow313 quantum module provides an experimental environment for learning about quantum circuits, local simulation, and post-quantum cryptographic concepts.

## Explore the module

Install the optional quantum dependencies:

```bash
python -m pip install -e ".[quantum]"
```

Discover the commands available in the installed version:

```bash
shadow313-quantum --help
shadow313 quantum --help
```

## Concepts

- **Quantum circuits:** express a computation as a sequence of gates and measurements.
- **Local simulation:** use a simulator to explore circuit behavior without connecting to quantum hardware.
- **Post-quantum signatures:** experiment with standardized digital-signature algorithms and public-key verification.
- **Record integrity:** use 313-BIND concepts to associate a payload with a digest, timestamp metadata, and signature.
- **Optional content addressing:** explore IPFS-style identifiers where explicitly configured.

## Important limitations

A local simulator is not a quantum computer and does not establish that a computation ran on quantum hardware. Simulated random bitstrings are not certified quantum randomness. Hardware-provider connections and advanced algorithms may be experimental, unavailable, or require separate configuration. A signature does not independently prove the identity of its key owner; applications must use a trusted-key policy.

The `...313` timestamp convention is a product-format convention. It does not create entropy, prove trusted time, guarantee uniqueness, or demonstrate physical execution.

Use the module for controlled research and learning. Review the current CLI help and tests before relying on a feature in another application.

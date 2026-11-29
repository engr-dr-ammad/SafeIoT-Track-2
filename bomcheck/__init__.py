"""bomcheck: unified SBOM / CBOM / AI-BOM verification for IoT device images.

Static evidence comes from an extracted device image (ELF files, package databases, license
files, certificates, AI models and runtimes). Live cryptographic evidence comes from the frozen
CryptoClaim CBOM verifier (cryptoclaim/, monitor/), which bomcheck calls but never modifies.
Absence of evidence is never reported as a confirmed absence.
"""
__version__ = "0.1.0"

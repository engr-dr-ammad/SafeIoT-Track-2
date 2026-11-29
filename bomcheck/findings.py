"""Finding record and the verification taxonomy (Track 2 classes -> finding codes)."""
TAXONOMY = {
    # code: (taxonomy class from the Track 2 guide, BOM)
    'MISSING_COMPONENT':          ('missing software component', 'SBOM'),
    'INCORRECT_VERSION':          ('incorrect component version', 'SBOM'),
    'UNDECLARED_DEPENDENCY':      ('undeclared dependency', 'SBOM'),
    'VULNERABLE_COMPONENT':       ('vulnerable component', 'SBOM'),
    'PATCHED_BY_DISTRIBUTOR':     ('vulnerable component (backport evidence)', 'SBOM'),
    'LICENSE_MISSING':            ('wrong or missing license information', 'SBOM'),
    'LICENSE_MISMATCH':           ('wrong or missing license information', 'SBOM'),
    'PROVENANCE_HASH_MISMATCH':   ('unverifiable provenance claim', 'SBOM'),
    'UNIDENTIFIED_BINARY':        ('missing software component', 'SBOM'),
    'NOT_FOUND_IN_IMAGE':         ('unverifiable provenance claim', 'SBOM'),
    'VERSION_UNVERIFIABLE':       ('unverifiable provenance claim', 'SBOM'),
    'CBOM_UNDECLARED':            ('undeclared cryptographic asset', 'CBOM'),
    'CBOM_CONTRADICTED':          ('cryptographic claim contradicted', 'CBOM'),
    'CBOM_CONFLICTING':           ('cryptographic claim conflicting', 'CBOM'),
    'CBOM_UNVERIFIED':            ('unverifiable provenance claim', 'CBOM'),
    'CBOM_ATTRIBUTE_MISMATCH':    ('weak key size / parameter mismatch', 'CBOM'),
    'DEPRECATED_PRIMITIVE':       ('deprecated cryptographic primitive', 'CBOM'),
    'WEAK_KEY':                   ('weak key size', 'CBOM'),
    'WEAK_PARAMETER':             ('weak key size / weak parameter', 'CBOM'),
    'UNSAFE_CRYPTO_USE':          ('unsafe use of a declared primitive (nonce reuse)', 'CBOM'),
    'CERT_EXPIRED':               ('expired or self-signed certificate', 'CBOM'),
    'CERT_NOT_YET_VALID':         ('expired or self-signed certificate', 'CBOM'),
    'CERT_SELF_SIGNED':           ('expired or self-signed certificate', 'CBOM'),
    'CERT_UNDECLARED':            ('undeclared cryptographic asset', 'CBOM'),
    'CERT_CLAIM_MISMATCH':        ('cryptographic claim contradicted', 'CBOM'),
    'PRIVATE_KEY_IN_IMAGE':       ('undeclared cryptographic asset', 'CBOM'),
    'UNDECLARED_MODEL':           ('missing AI model metadata', 'AIBOM'),
    'MISSING_MODEL_METADATA':     ('missing AI model metadata', 'AIBOM'),
    'MODEL_HASH_MISMATCH':        ('unverifiable provenance claim', 'AIBOM'),
    'MODEL_NOT_FOUND':            ('unverifiable provenance claim', 'AIBOM'),
    'INCONSISTENT_RUNTIME':       ('inconsistent AI model/runtime dependency', 'AIBOM'),
    'UNVERIFIABLE_PROVENANCE':    ('unverifiable provenance claim', 'AIBOM'),
    'IMAGE_UNVERIFIABLE':         ('unverifiable provenance claim', 'ALL'),
}
SEV = ('info', 'low', 'medium', 'high')


def F(code, subject, status='CONFIRMED', severity='medium', declared=None, observed=None, evidence=(), detail=''):
    """status: CONFIRMED (evidence demonstrates it) | UNVERIFIED (claim cannot be checked) | INFO."""
    tax, bom = TAXONOMY[code]
    return {'code': code, 'taxonomy': tax, 'bom': bom, 'status': status, 'severity': severity, 'subject': subject,
            'declared': declared, 'observed': observed, 'evidence': list(evidence), 'detail': detail}

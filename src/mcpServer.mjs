import fs from 'node:fs';
import path from 'node:path';
import {
  auditTlsBundle,
  extractPemBlocks,
  matchHostnameSan,
  parseX509CertificateDer,
} from './engine.mjs';

export const SERVER_VERSION = '1.0.0';

export const SERVER_INSTRUCTIONS =
  'Use certguard-mcp to decode X.509 PEM/DER certificate bundles offline, detect inverted Leaf -> Intermediate CA chains and weak SHA-1 or <2048-bit RSA keys, verify mathematical SubjectPublicKeyInfo (SPKI) parity across Certificate, CSR, and Private Key without exposing private scalars, validate RFC 6125 wildcard SAN coverage, and extract gateway hex serial numbers and SHA-256 SPKI pins.';

const READ_ONLY_ANNOTATIONS = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

export const X509_AUDIT_RULES_CATALOG = [
  {
    code: 'CHAIN_LEAF_NOT_FIRST',
    severity: 'CRITICAL',
    summary: 'Slot #1 in fullchain.pem is an Intermediate or Root CA instead of the end-entity Leaf certificate.',
  },
  {
    code: 'CHAIN_ORDER_INVERTED',
    severity: 'HIGH',
    summary: 'Intermediate CA certificates follow out-of-order AKI -> SKI topology, breaking curl, Node.js, Android, and webhooks.',
  },
  {
    code: 'CHAIN_MISSING_INTERMEDIATE',
    severity: 'HIGH',
    summary: 'Single server leaf certificate deployed without its Intermediate CA chain.',
  },
  {
    code: 'KEY_CERT_MISMATCH',
    severity: 'CRITICAL',
    summary: 'Certificate SubjectPublicKeyInfo (SPKI) does not match the provided private key (SSL_CTX_check_private_key mismatch).',
  },
  {
    code: 'WILDCARD_APEX_TRAP',
    severity: 'CRITICAL',
    summary: 'RFC 6125 wildcard SAN (*.example.com) does not cover bare apex hostname (example.com).',
  },
  {
    code: 'WILDCARD_MULTILEVEL_TRAP',
    severity: 'CRITICAL',
    summary: 'RFC 6125 wildcard SAN (*.example.com) does not cross dots to cover multi-level subdomains (a.b.example.com).',
  },
  {
    code: 'WEAK_PUBLIC_KEY_SIZE',
    severity: 'CRITICAL',
    summary: 'RSA modulus length is below the 2048-bit CABF / OpenSSL 3 security baseline.',
  },
  {
    code: 'WEAK_SIGNATURE_ALG',
    severity: 'CRITICAL',
    summary: 'Non-root certificate uses deprecated SHA-1 or MD5 signature algorithm.',
  },
];

export const TOOLS = [
  {
    name: 'audit_x509_pem_chain',
    description:
      'Decodes X.509 PEM or Base64 DER certificate bundles, detects scrambled Leaf -> Intermediate CA order, missing intermediates, weak SHA-1/<2048-bit RSA keys, and expiry countdowns.',
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        certPem: {
          type: 'string',
          description: 'X.509 PEM certificate or fullchain.pem bundle text (only public CERTIFICATE blocks are emitted).',
        },
        certPath: {
          type: 'string',
          description: 'Optional local file path to a .pem, .crt, or .cer certificate bundle when certPem is omitted.',
        },
        stripRoot: {
          type: 'boolean',
          description: 'When true (default), strips redundant self-signed Root CA certificates from autoOrderedFullchainPem.',
        },
        referenceTimeIso: {
          type: 'string',
          description: 'Optional ISO-8601 timestamp overriding wall-clock time for deterministic expiry calculations.',
        },
        minDaysRemaining: {
          type: 'number',
          description: 'Optional custom expiry warning threshold in days (defaults to 30).',
        },
      },
    },
  },
  {
    name: 'verify_spki_key_and_csr_match',
    description:
      'Verifies mathematical SubjectPublicKeyInfo (SPKI) match across Certificate, PKCS#10 CSR, and PKCS#8/PKCS#1/SEC1 Private Key locally without exposing private key scalars.',
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        certPem: {
          type: 'string',
          description: 'Optional X.509 PEM certificate text to verify against the private key and/or CSR.',
        },
        certPath: {
          type: 'string',
          description: 'Optional local file path to the X.509 certificate file when certPem is omitted.',
        },
        keyPem: {
          type: 'string',
          description: 'Optional PKCS#8, PKCS#1 RSA, SEC1 EC, or SPKI PEM key text evaluated strictly in local memory.',
        },
        keyPath: {
          type: 'string',
          description: 'Optional local file path to the private key file when keyPem is omitted.',
        },
        csrPem: {
          type: 'string',
          description: 'Optional PKCS#10 Certificate Signing Request (.csr) PEM text.',
        },
        csrPath: {
          type: 'string',
          description: 'Optional local file path to the PKCS#10 .csr file when csrPem is omitted.',
        },
      },
    },
  },
  {
    name: 'check_hostname_rfc6125_san',
    description:
      'Validates target hostnames and IPv4/IPv6 literals against X.509 SubjectAltName DNS/IP entries per RFC 6125, catching bare-apex *.example.com and multi-level wildcard traps.',
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        certPem: {
          type: 'string',
          description: 'X.509 PEM certificate or bundle whose leaf SubjectAltName extension will be checked.',
        },
        certPath: {
          type: 'string',
          description: 'Optional local file path to the X.509 certificate when certPem is omitted.',
        },
        hostname: {
          type: 'string',
          description: 'Single target hostname or IP literal (e.g. "example.com", "api.v2.example.com", or "10.20.30.40").',
        },
        hostnames: {
          type: 'array',
          items: { type: 'string' },
          description: 'Optional list of multiple target hostnames or IP literals to validate in one call.',
        },
      },
    },
  },
  {
    name: 'extract_cert_serial_and_spki_pins',
    description:
      'Extracts uppercase contiguous Hex serial numbers (for WeChat Pay v3 serial_no and mTLS gateways), SHA-256 certificate thumbprints, and Base64 SHA-256 SPKI pins.',
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        certPem: {
          type: 'string',
          description: 'X.509 PEM certificate or bundle from which serial numbers and SPKI pins are extracted.',
        },
        certPath: {
          type: 'string',
          description: 'Optional local file path to the X.509 certificate when certPem is omitted.',
        },
        includeChain: {
          type: 'boolean',
          description: 'When true, returns serial numbers and SPKI pins for every certificate in the ordered chain.',
        },
      },
    },
  },
];

export const PROMPTS = [
  {
    name: 'audit-tls-fullchain-bundle',
    description:
      'Audit a fullchain.pem bundle for inverted Leaf -> Intermediate CA ordering, missing intermediates, weak keys, and expiry countdowns.',
    arguments: [
      {
        name: 'certPath',
        description: 'Path to the .pem or .crt certificate bundle to inspect.',
        required: true,
      },
      {
        name: 'hostname',
        description: 'Optional production hostname to verify against RFC 6125 SubjectAltName.',
        required: false,
      },
    ],
  },
  {
    name: 'verify-renewal-key-csr-parity',
    description:
      'Verify mathematical SubjectPublicKeyInfo (SPKI) match across renewed Certificate, CSR, and Private Key files without exposing key scalars.',
    arguments: [
      {
        name: 'certPath',
        description: 'Path to the newly issued X.509 certificate file.',
        required: true,
      },
      {
        name: 'keyPath',
        description: 'Path to the local private key file.',
        required: true,
      },
      {
        name: 'csrPath',
        description: 'Optional path to the PKCS#10 CSR file.',
        required: false,
      },
    ],
  },
];

export const RESOURCES = [
  {
    uri: 'certguard://rules/x509-chain-and-rfc6125-catalog',
    name: 'X.509 Chain Topology, Key Parity & RFC 6125 Wildcard Audit Rules',
    description: 'Structured JSON catalog of CertGuard X.509 chain ordering, key strength, SPKI parity, and RFC 6125 SAN rules.',
    mimeType: 'application/json',
  },
  {
    uri: 'certguard://guides/zero-downtime-tls-renewal-checklist',
    name: 'Zero-Downtime TLS Certificate Renewal & Gateway Serial Checklist',
    description: 'Operational checklist preventing Nginx key-mismatch aborts, Android/webhook AIA failures, and bare-apex SAN outages.',
    mimeType: 'text/markdown',
  },
];

const RESOURCE_CONTENTS = {
  'certguard://rules/x509-chain-and-rfc6125-catalog': JSON.stringify(
    {
      version: SERVER_VERSION,
      ruleCount: X509_AUDIT_RULES_CATALOG.length,
      rules: X509_AUDIT_RULES_CATALOG,
    },
    null,
    2
  ),
  'certguard://guides/zero-downtime-tls-renewal-checklist': [
    '# Zero-Downtime TLS Renewal & Gateway Serial Checklist',
    '',
    '1. **Leaf-First Chain Topology**: Always place the server end-entity certificate first in `fullchain.pem`, followed immediately by its issuing Intermediate CA(s), and omit self-signed Root CAs.',
    '2. **Mathematical SPKI Parity**: Confirm `spkiSha256Base64` matches between the new `fullchain.pem` leaf and local private key file before running `nginx -t && nginx -s reload`.',
    '3. **RFC 6125 Wildcard Coverage**: A certificate with `DNS:*.example.com` covers `api.example.com`, but NEVER bare apex `example.com` or multi-level `pay.api.example.com`.',
    '4. **Gateway Hex Serial**: Payment gateways such as WeChat Pay v3 require uppercase contiguous hexadecimal `serial_no` without colons.',
  ].join('\n'),
};

function loadOptionalText(inlineVal, pathVal, label) {
  if (typeof inlineVal === 'string' && inlineVal.trim()) {
    return inlineVal;
  }
  if (typeof pathVal === 'string' && pathVal.trim()) {
    const abs = path.resolve(pathVal.trim());
    if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) {
      throw new Error(`FILE_NOT_FOUND: ${label} file does not exist at ${abs}`);
    }
    return fs.readFileSync(abs, 'utf8');
  }
  return '';
}

function loadRequiredText(inlineVal, pathVal, label) {
  const txt = loadOptionalText(inlineVal, pathVal, label);
  if (!txt) {
    throw new Error(`Missing required ${label} input (provide inline PEM text or a valid file path).`);
  }
  return txt;
}

function summarizePublicCert(cert) {
  if (!cert) return null;
  return {
    subjectDn: cert.subject.text,
    commonName: cert.subject.CN || null,
    issuerDn: cert.issuer.text,
    serialNumberHex: cert.serialNumberHex,
    serialNumberColon: cert.serialNumberColon,
    notBefore: cert.notBefore,
    notAfter: cert.notAfter,
    daysRemaining: cert.daysRemaining,
    validityDaysTotal: cert.validityDaysTotal,
    isExpired: cert.isExpired,
    isNotYetValid: cert.isNotYetValid,
    isCA: Boolean(cert.basicConstraints?.isCA),
    isSelfIssued: cert.isSelfIssued,
    signatureAlgorithm: cert.signatureAlgorithm,
    signatureWeak: cert.signatureWeak,
    keyType: cert.spki.keyType,
    curveName: cert.spki.curveName || null,
    bitLength: cert.spki.bitLength,
    spkiPinSha256Base64: cert.spki.spkiSha256Base64,
    spkiPinSha256Hex: cert.spki.spkiSha256Hex,
    sha256ThumbprintColon: cert.sha256FingerprintColon,
    sha256ThumbprintHex: cert.sha256FingerprintHex,
    skiHex: cert.skiHex || null,
    akiHex: cert.akiHex || null,
    san: cert.san,
  };
}

function sanitizeSpkiOnly(spki) {
  if (!spki) return null;
  return {
    keyType: spki.keyType,
    curveName: spki.curveName || null,
    bitLength: spki.bitLength,
    spkiSha256Hex: spki.spkiSha256Hex,
    spkiSha256Base64: spki.spkiSha256Base64,
  };
}

export async function executeTool(toolName, args = {}) {
  if (toolName === 'audit_x509_pem_chain') {
    const rawCert = loadRequiredText(args.certPem, args.certPath, 'certPem/certPath');
    const stripRoot = args.stripRoot !== false;
    const now =
      typeof args.referenceTimeIso === 'string' && args.referenceTimeIso.trim()
        ? new Date(args.referenceTimeIso.trim())
        : new Date();
    if (Number.isNaN(now.getTime())) {
      throw new Error(`Invalid referenceTimeIso timestamp: ${args.referenceTimeIso}`);
    }
    const minDays = Number.isFinite(Number(args.minDaysRemaining)) ? Number(args.minDaysRemaining) : 30;

    // Filter strictly to certificate blocks so embedded keys are never echoed
    const blocks = extractPemBlocks(rawCert).filter(
      (b) =>
        !b.isEncryptedHeader &&
        (b.label === 'CERTIFICATE' ||
          b.label === 'TRUSTED CERTIFICATE' ||
          b.label === 'X509 CERTIFICATE' ||
          b.label === 'DER_BINARY' ||
          b.label === 'DER_BASE64')
    );
    if (blocks.length === 0) {
      throw new Error('NO_CERTIFICATE_FOUND: Input did not contain any valid X.509 PEM or Base64 DER certificate block.');
    }

    const cleanCertInput =
      blocks[0].label === 'DER_BASE64' || blocks[0].label === 'DER_BINARY' ? rawCert : auditCertOnlyInput(rawCert);
    const audit = auditTlsBundle({
      certInput: cleanCertInput,
      stripRoot,
      now,
    });

    const customExpiring = audit.chain.orderedChain
      .filter((c) => !c.isExpired && c.daysRemaining <= minDays)
      .map((c) => ({
        subjectDn: c.subject.text,
        notAfter: c.notAfter,
        daysRemaining: c.daysRemaining,
      }));

    return {
      status: customExpiring.length > 0 && audit.status === 'PASS' ? 'WARN' : audit.status,
      safetyScore: audit.safetyScore,
      counts: audit.counts,
      minDaysRemainingThreshold: minDays,
      expiringWithinThreshold: customExpiring,
      chainTopology: {
        inputCertCount: audit.chain.inputCertCount,
        uniqueCertCount: audit.chain.uniqueCertCount,
        duplicateCount: audit.chain.duplicateCount,
        wasLeafNotFirst: audit.chain.wasLeafNotFirst,
        wasOrderScrambled: audit.chain.wasOrderScrambled,
        hadBundledRootCa: audit.chain.hadBundledRootCa,
        missingIntermediate: audit.chain.missingIntermediate,
        missingLeafCert: audit.chain.missingLeafCert,
        orphanCount: audit.chain.orphanCount,
      },
      leafCertificate: summarizePublicCert(audit.leafCert),
      orderedCertificates: audit.chain.orderedChain.map(summarizePublicCert),
      autoOrderedFullchainPem: audit.chain.healedFullchainPem,
      findings: audit.findings.map((f) => ({
        code: f.code,
        severity: f.severity,
        title: f.titleEn,
        detail: f.detailEn,
        remedy: f.remedyEn,
      })),
    };
  }

  if (toolName === 'verify_spki_key_and_csr_match') {
    const certInput = loadOptionalText(args.certPem, args.certPath, 'certPem/certPath');
    const keyInput = loadOptionalText(args.keyPem, args.keyPath, 'keyPem/keyPath');
    const csrInput = loadOptionalText(args.csrPem, args.csrPath, 'csrPem/csrPath');

    const providedCount = [Boolean(certInput), Boolean(keyInput), Boolean(csrInput)].filter(Boolean).length;
    if (providedCount < 2) {
      throw new Error(
        'Provide at least two artifacts among (certPem/certPath, keyPem/keyPath, csrPem/csrPath) to verify SPKI parity.'
      );
    }

    const audit = auditTlsBundle({
      certInput,
      keyInput,
      csrInput,
    });

    const relevantCodes = new Set([
      'CERT_ASN1_PARSE_ERROR',
      'KEY_ASN1_PARSE_ERROR',
      'CSR_ASN1_PARSE_ERROR',
      'ENCRYPTED_PRIVATE_KEY',
      'PRIVATE_KEY_INTERNAL_INCONSISTENT',
      'KEY_CERT_MISMATCH',
      'CSR_KEY_MISMATCH',
      'CERT_CSR_MISMATCH',
    ]);
    const parityFindings = audit.findings
      .filter((f) => relevantCodes.has(f.code))
      .map((f) => ({
        code: f.code,
        severity: f.severity,
        title: f.titleEn,
        detail: f.detailEn,
        remedy: f.remedyEn,
      }));

    const checks = [
      audit.keyParity.certKeyMatched,
      audit.keyParity.csrKeyMatched,
      audit.keyParity.certCsrMatched,
    ].filter((v) => typeof v === 'boolean');

    const keySelfConsistent = audit.parsedKey ? Boolean(audit.parsedKey.internalConsistent) : true;
    const allProvidedMatched =
      checks.length > 0 && checks.every((v) => v === true) && keySelfConsistent && parityFindings.length === 0;

    return {
      allProvidedMatched,
      verdict: allProvidedMatched ? 'SPKI_PARITY_VERIFIED' : 'SPKI_MISMATCH_OR_KEY_ERROR',
      privateScalarExposed: false,
      keyParity: audit.keyParity,
      certificateSpki: audit.leafCert ? sanitizeSpkiOnly(audit.leafCert.spki) : null,
      privateKeyMetadata: audit.parsedKey
        ? {
            containerFormat: audit.parsedKey.containerFormat,
            internalConsistent: audit.parsedKey.internalConsistent,
            derivedPublicSpki: sanitizeSpkiOnly(audit.parsedKey.spki),
          }
        : null,
      csrMetadata: audit.parsedCsr
        ? {
            subjectDn: audit.parsedCsr.subject?.text || null,
            signatureAlgorithm: audit.parsedCsr.signatureAlgorithm || null,
            san: audit.parsedCsr.san || null,
            spki: sanitizeSpkiOnly(audit.parsedCsr.spki),
          }
        : null,
      findings: parityFindings,
    };
  }

  if (toolName === 'check_hostname_rfc6125_san') {
    const rawCert = loadRequiredText(args.certPem, args.certPath, 'certPem/certPath');
    const targets = [];
    if (typeof args.hostname === 'string' && args.hostname.trim()) {
      targets.push(args.hostname.trim());
    }
    if (Array.isArray(args.hostnames)) {
      for (const h of args.hostnames) {
        if (typeof h === 'string' && h.trim() && !targets.includes(h.trim())) {
          targets.push(h.trim());
        }
      }
    }
    if (targets.length === 0) {
      throw new Error('Provide hostname or a non-empty hostnames array to validate against SubjectAltName.');
    }

    const auditBase = auditTlsBundle({ certInput: auditCertOnlyInput(rawCert) });
    if (!auditBase.leafCert) {
      throw new Error('NO_LEAF_CERTIFICATE: Unable to parse an X.509 certificate from certPem/certPath.');
    }

    const leaf = auditBase.leafCert;
    const results = targets.map((targetHost) => {
      const verdict = matchHostnameSan(targetHost, leaf);
      const singleAudit = auditTlsBundle({ certInput: leaf.normalizedPem, hostname: targetHost });
      const sanFinding = singleAudit.findings.find((f) =>
        [
          'WILDCARD_APEX_TRAP',
          'WILDCARD_MULTILEVEL_TRAP',
          'MISSING_SAN_EXTENSION',
          'IP_IN_DNS_SAN_TRAP',
          'IP_SAN_MISMATCH',
          'HOSTNAME_SAN_MISMATCH',
        ].includes(f.code)
      );
      return {
        requestedTarget: targetHost,
        normalizedTarget: verdict.cleanHost || targetHost.toLowerCase(),
        matched: verdict.matched,
        matchedPattern: verdict.matchedPattern || null,
        reasonCode: verdict.reasonCode || null,
        trapPattern: verdict.trapPattern || null,
        remediation: sanFinding ? sanFinding.remedyEn : null,
      };
    });

    return {
      allMatched: results.every((r) => r.matched),
      subjectDn: leaf.subject.text,
      hasSanExtension: leaf.hasSanExtension,
      sanEntries: leaf.san,
      results,
    };
  }

  if (toolName === 'extract_cert_serial_and_spki_pins') {
    const rawCert = loadRequiredText(args.certPem, args.certPath, 'certPem/certPath');
    const audit = auditTlsBundle({ certInput: auditCertOnlyInput(rawCert) });
    if (!audit.leafCert) {
      throw new Error('NO_LEAF_CERTIFICATE: Unable to parse an X.509 certificate from certPem/certPath.');
    }

    const formatPinRecord = (cert, role) => ({
      role,
      subjectDn: cert.subject.text,
      issuerDn: cert.issuer.text,
      serialNumberHexUpper: cert.serialNumberHex,
      serialNumberColon: cert.serialNumberColon,
      sha256ThumbprintHexUpper: cert.sha256FingerprintHex,
      sha256ThumbprintColon: cert.sha256FingerprintColon,
      sha1ThumbprintColon: cert.sha1FingerprintColon,
      spkiPinSha256Base64: cert.spki.spkiSha256Base64,
      spkiPinSha256HexUpper: cert.spki.spkiSha256Hex,
      pinSha256Directive: `pin-sha256="${cert.spki.spkiSha256Base64}"`,
      keyType: cert.spki.keyType,
      bitLength: cert.spki.bitLength,
      notBefore: cert.notBefore,
      notAfter: cert.notAfter,
      daysRemaining: cert.daysRemaining,
    });

    const leafRecord = formatPinRecord(audit.leafCert, 'LEAF');
    const response = {
      leaf: leafRecord,
      gatewayEnvSnippet: [
        `WECHATPAY_MCH_SERIAL_NO="${leafRecord.serialNumberHexUpper}"`,
        `CERT_SHA256_THUMBPRINT="${leafRecord.sha256ThumbprintColon}"`,
        `SPKI_PIN_SHA256_BASE64="${leafRecord.spkiPinSha256Base64}"`,
      ].join('\n'),
    };

    if (args.includeChain) {
      response.chainCertificates = audit.chain.orderedChain.map((c, idx) =>
        formatPinRecord(c, idx === 0 ? 'LEAF' : c.isSelfIssued ? 'ROOT_CA' : `INTERMEDIATE_CA_${idx}`)
      );
    }

    return response;
  }

  throw new Error(`Unknown tool: ${toolName}`);
}

function auditCertOnlyInput(rawText) {
  const blocks = extractPemBlocks(rawText);
  const certDers = blocks.filter(
    (b) =>
      !b.isEncryptedHeader &&
      (b.label === 'CERTIFICATE' ||
        b.label === 'TRUSTED CERTIFICATE' ||
        b.label === 'X509 CERTIFICATE' ||
        b.label === 'DER_BINARY' ||
        b.label === 'DER_BASE64')
  );
  if (certDers.length === 0) return rawText;
  return certDers.map((b) => parseX509CertificateDer(b.derBytes).normalizedPem).join('\n');
}

export function createJsonRpcHandler() {
  return async function handleMessage(msg) {
    if (!msg || typeof msg !== 'object' || !msg.method) return null;
    const { id, method, params } = msg;

    if (id === undefined || id === null) return null;

    try {
      if (method === 'initialize') {
        return {
          jsonrpc: '2.0',
          id,
          result: {
            protocolVersion: params?.protocolVersion || '2024-11-05',
            capabilities: { tools: {}, prompts: {}, resources: {} },
            serverInfo: { name: 'certguard-mcp', version: SERVER_VERSION },
            instructions: SERVER_INSTRUCTIONS,
          },
        };
      }
      if (method === 'ping' || method === 'logging/setLevel') {
        return { jsonrpc: '2.0', id, result: {} };
      }
      if (method === 'tools/list') {
        return { jsonrpc: '2.0', id, result: { tools: TOOLS } };
      }
      if (method === 'prompts/list') {
        return { jsonrpc: '2.0', id, result: { prompts: PROMPTS } };
      }
      if (method === 'prompts/get') {
        const promptName = params?.name;
        const found = PROMPTS.find((p) => p.name === promptName);
        if (!found) {
          return {
            jsonrpc: '2.0',
            id,
            error: { code: -32602, message: `Unknown prompt: ${promptName}` },
          };
        }
        const userText =
          promptName === 'audit-tls-fullchain-bundle'
            ? `Use audit_x509_pem_chain${params?.arguments?.hostname ? ` and check_hostname_rfc6125_san (hostname: "${params.arguments.hostname}")` : ''} to inspect certificate bundle "${params?.arguments?.certPath || './fullchain.pem'}" for inverted chain order, missing Intermediate CAs, weak keys, and expiry countdowns.`
            : `Use verify_spki_key_and_csr_match to verify mathematical SubjectPublicKeyInfo parity across certificate "${params?.arguments?.certPath || './cert.pem'}", private key "${params?.arguments?.keyPath || './privkey.key'}"${params?.arguments?.csrPath ? `, and CSR "${params.arguments.csrPath}"` : ''} without exposing any private key scalars.`;
        return {
          jsonrpc: '2.0',
          id,
          result: {
            description: found.description,
            messages: [{ role: 'user', content: { type: 'text', text: userText } }],
          },
        };
      }
      if (method === 'resources/list') {
        return { jsonrpc: '2.0', id, result: { resources: RESOURCES } };
      }
      if (method === 'resources/read') {
        const uri = params?.uri;
        const meta = RESOURCES.find((r) => r.uri === uri);
        if (!meta || !(uri in RESOURCE_CONTENTS)) {
          return {
            jsonrpc: '2.0',
            id,
            error: { code: -32602, message: `Unknown resource URI: ${uri}` },
          };
        }
        return {
          jsonrpc: '2.0',
          id,
          result: {
            contents: [{ uri: meta.uri, mimeType: meta.mimeType, text: RESOURCE_CONTENTS[uri] }],
          },
        };
      }
      if (method === 'resources/templates/list') {
        return { jsonrpc: '2.0', id, result: { resourceTemplates: [] } };
      }
      if (method === 'tools/call') {
        const toolName = params?.name;
        const toolArgs = params?.arguments || {};
        const output = await executeTool(toolName, toolArgs);
        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(output, null, 2) }],
          },
        };
      }
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32601, message: `Method not found: ${method}` },
      };
    } catch (err) {
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32000, message: err?.message || String(err) },
      };
    }
  };
}

export function startStdioServer(stdin = process.stdin, stdout = process.stdout) {
  const handle = createJsonRpcHandler();
  let buffer = Buffer.alloc(0);
  let processing = false;

  async function processBuffer() {
    if (processing) return;
    processing = true;
    try {
      while (buffer.length > 0) {
        let trimIdx = 0;
        while (
          trimIdx < buffer.length &&
          (buffer[trimIdx] === 13 || buffer[trimIdx] === 10 || buffer[trimIdx] === 32 || buffer[trimIdx] === 9)
        ) {
          trimIdx += 1;
        }
        if (trimIdx > 0) {
          buffer = buffer.subarray(trimIdx);
          if (buffer.length === 0) return;
        }

        const headStr = buffer.subarray(0, Math.min(buffer.length, 64)).toString('utf8');
        if (/^Content-Length:/i.test(headStr)) {
          const sepIdx = buffer.indexOf('\r\n\r\n');
          if (sepIdx === -1) return;
          const headerText = buffer.subarray(0, sepIdx).toString('utf8');
          const m = headerText.match(/Content-Length:\s*(\d+)/i);
          if (!m) {
            buffer = Buffer.alloc(0);
            return;
          }
          const len = Number(m[1]);
          const bodyStart = sepIdx + 4;
          if (buffer.length < bodyStart + len) return;
          const bodyBuf = buffer.subarray(bodyStart, bodyStart + len);
          buffer = buffer.subarray(bodyStart + len);
          const msg = JSON.parse(bodyBuf.toString('utf8'));
          const reply = await handle(msg);
          if (reply) {
            const payload = Buffer.from(JSON.stringify(reply), 'utf8');
            stdout.write(`Content-Length: ${payload.length}\r\n\r\n`);
            stdout.write(payload);
          }
        } else {
          const nlIdx = buffer.indexOf('\n');
          if (nlIdx === -1) return;
          const line = buffer.subarray(0, nlIdx).toString('utf8').trim();
          buffer = buffer.subarray(nlIdx + 1);
          if (!line) continue;
          const msg = JSON.parse(line);
          const reply = await handle(msg);
          if (reply) stdout.write(`${JSON.stringify(reply)}\n`);
        }
      }
    } finally {
      processing = false;
    }
  }

  stdin.on('data', (chunk) => {
    const bufChunk = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8');
    buffer = Buffer.concat([buffer, bufChunk]);
    void processBuffer();
  });
}

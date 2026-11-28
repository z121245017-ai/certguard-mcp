import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
  bytesToHexUpper,
  derBitString,
  derIntegerUnsigned,
  derNode,
  derNull,
  derOctetString,
  derOid,
  derSequence,
  derSet,
  sha1Bytes,
  wrapPemBlock,
} from '../src/engine.mjs';
import { PROMPTS, RESOURCES, TOOLS, createJsonRpcHandler, executeTool } from '../src/mcpServer.mjs';
import { runGitHubAction } from '../bin/github-action.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const projectRoot = path.resolve(__dirname, '..');
const cliBin = path.join(projectRoot, 'bin', 'certguard-mcp.mjs');

const ATTR_OIDS = {
  C: '2.5.4.6',
  O: '2.5.4.10',
  OU: '2.5.4.11',
  CN: '2.5.4.3',
};

function encodeDn(rdns) {
  return derSequence(
    ...rdns.map(([k, v]) => {
      const bytes = new TextEncoder().encode(String(v));
      const tag = k === 'C' ? 0x13 : 0x0c;
      return derSet(derSequence(derOid(ATTR_OIDS[k] || k), derNode(tag, bytes)));
    })
  );
}

function encodeUtcTime(iso) {
  const d = new Date(iso);
  const pad2 = (n) => String(n).padStart(2, '0');
  const yy = pad2(d.getUTCFullYear() % 100);
  const str = `${yy}${pad2(d.getUTCMonth() + 1)}${pad2(d.getUTCDate())}${pad2(d.getUTCHours())}${pad2(d.getUTCMinutes())}${pad2(d.getUTCSeconds())}Z`;
  return derNode(0x17, new TextEncoder().encode(str));
}

function encodeExt(oid, critical, valDer) {
  return critical
    ? derSequence(derOid(oid), new Uint8Array([0x01, 0x01, 0xff]), derOctetString(valDer))
    : derSequence(derOid(oid), derOctetString(valDer));
}

function makeSignedCert({
  serialHex = '47B98C12A09E3301F884DC65221190AA88776655',
  subjectRdns,
  issuerRdns,
  notBefore = '2026-06-01T00:00:00Z',
  notAfter = '2027-06-01T00:00:00Z',
  subjectPublicKey,
  issuerPrivateKey,
  issuerPublicKey = null,
  hashAlg = 'sha256',
  isCA = false,
  dnsNames = [],
  ipAddresses = [],
  wrongIpInDnsNames = [],
  includeSan = true,
}) {
  const spkiDer = new Uint8Array(subjectPublicKey.export({ type: 'spki', format: 'der' }));
  const ski = sha1Bytes(spkiDer);
  const issuerSpki = issuerPublicKey
    ? new Uint8Array(issuerPublicKey.export({ type: 'spki', format: 'der' }))
    : null;
  const aki = issuerSpki ? sha1Bytes(issuerSpki) : null;
  const serialBytes = new Uint8Array(Buffer.from(serialHex, 'hex'));

  const keyType = issuerPrivateKey.asymmetricKeyType;
  let sigAlgDer;
  if (keyType === 'ec') {
    sigAlgDer = derSequence(derOid('1.2.840.10045.4.3.2'));
  } else if (hashAlg === 'sha1') {
    sigAlgDer = derSequence(derOid('1.2.840.113549.1.1.5'), derNull());
  } else {
    sigAlgDer = derSequence(derOid('1.2.840.113549.1.1.11'), derNull());
  }

  const exts = [];
  exts.push(encodeExt('2.5.29.19', isCA, isCA ? derSequence(new Uint8Array([0x01, 0x01, 0xff])) : derSequence()));
  exts.push(encodeExt('2.5.29.14', false, derOctetString(ski)));
  if (aki && !isCA) {
    exts.push(encodeExt('2.5.29.35', false, derSequence(derNode(0x80, aki))));
  }
  if (includeSan && (dnsNames.length > 0 || ipAddresses.length > 0 || wrongIpInDnsNames.length > 0)) {
    const gns = [
      ...dnsNames.map((d) => derNode(0x82, new TextEncoder().encode(d))),
      ...wrongIpInDnsNames.map((ip) => derNode(0x82, new TextEncoder().encode(ip))),
      ...ipAddresses.map((ip) => derNode(0x87, new Uint8Array(ip.split('.').map(Number)))),
    ];
    exts.push(encodeExt('2.5.29.17', false, derSequence(...gns)));
  }

  const tbs = derSequence(
    derNode(0xa0, derIntegerUnsigned(new Uint8Array([2]))),
    derIntegerUnsigned(serialBytes),
    sigAlgDer,
    encodeDn(issuerRdns),
    derSequence(encodeUtcTime(notBefore), encodeUtcTime(notAfter)),
    encodeDn(subjectRdns),
    spkiDer,
    derNode(0xa3, derSequence(...exts))
  );
  const sig = crypto.sign(hashAlg, Buffer.from(tbs), issuerPrivateKey);
  const certDer = derSequence(tbs, sigAlgDer, derBitString(new Uint8Array(sig), 0));
  return wrapPemBlock('CERTIFICATE', certDer);
}

function makeSignedCsr({ subjectRdns, publicKey, privateKey, dnsNames = [] }) {
  const spkiDer = new Uint8Array(publicKey.export({ type: 'spki', format: 'der' }));
  const sigAlgDer =
    privateKey.asymmetricKeyType === 'ec'
      ? derSequence(derOid('1.2.840.10045.4.3.2'))
      : derSequence(derOid('1.2.840.113549.1.1.11'), derNull());
  let attrs = derNode(0xa0, new Uint8Array(0));
  if (dnsNames.length > 0) {
    const sanExt = encodeExt(
      '2.5.29.17',
      false,
      derSequence(...dnsNames.map((d) => derNode(0x82, new TextEncoder().encode(d))))
    );
    attrs = derNode(0xa0, derSequence(derOid('1.2.840.113549.1.9.14'), derSet(derSequence(sanExt))));
  }
  const reqInfo = derSequence(derIntegerUnsigned(new Uint8Array([0])), encodeDn(subjectRdns), spkiDer, attrs);
  const sig = crypto.sign('sha256', Buffer.from(reqInfo), privateKey);
  return wrapPemBlock('CERTIFICATE REQUEST', derSequence(reqInfo, sigAlgDer, derBitString(new Uint8Array(sig), 0)));
}

// Shared synthetic PKI generated cleanly in memory at test startup
const rootPair = crypto.generateKeyPairSync('rsa', { modulusLength: 2048, publicExponent: 0x10001 });
const intPair = crypto.generateKeyPairSync('rsa', { modulusLength: 2048, publicExponent: 0x10001 });
const leafEcPair = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const staleRsaPair = crypto.generateKeyPairSync('rsa', { modulusLength: 2048, publicExponent: 0x10001 });

const rootDn = [['C', 'US'], ['O', 'CertGuard Test Root'], ['CN', 'CertGuard Test Root CA']];
const intDn = [['C', 'US'], ['O', 'CertGuard Test Root'], ['CN', 'CertGuard Intermediate CA R1']];
const leafDn = [['C', 'US'], ['O', 'Acme Edge Gateway'], ['CN', '*.example.com']];

const rootPem = makeSignedCert({
  serialHex: '0100AABBCCDDEEFF11223344',
  subjectRdns: rootDn,
  issuerRdns: rootDn,
  notBefore: '2024-01-01T00:00:00Z',
  notAfter: '2035-01-01T00:00:00Z',
  subjectPublicKey: rootPair.publicKey,
  issuerPrivateKey: rootPair.privateKey,
  isCA: true,
  includeSan: false,
});

const intPem = makeSignedCert({
  serialHex: '0200AABBCCDDEEFF55667788',
  subjectRdns: intDn,
  issuerRdns: rootDn,
  notBefore: '2025-01-01T00:00:00Z',
  notAfter: '2031-01-01T00:00:00Z',
  subjectPublicKey: intPair.publicKey,
  issuerPrivateKey: rootPair.privateKey,
  issuerPublicKey: rootPair.publicKey,
  isCA: true,
  includeSan: false,
});

const leafPem = makeSignedCert({
  serialHex: '47B98C12A09E3301F884DC65221190AA88776655',
  subjectRdns: leafDn,
  issuerRdns: intDn,
  notBefore: '2026-07-01T00:00:00Z',
  notAfter: '2027-07-15T00:00:00Z',
  subjectPublicKey: leafEcPair.publicKey,
  issuerPrivateKey: intPair.privateKey,
  issuerPublicKey: intPair.publicKey,
  dnsNames: ['*.example.com', 'status.example.org'],
  ipAddresses: ['10.20.30.40'],
});

const leafCsrPem = makeSignedCsr({
  subjectRdns: leafDn,
  publicKey: leafEcPair.publicKey,
  privateKey: leafEcPair.privateKey,
  dnsNames: ['*.example.com', 'status.example.org'],
});

test('1. Tool schemas enforce additionalProperties: false, >=40-char descriptions, and boolean safety annotations', () => {
  assert.equal(TOOLS.length, 4);
  assert.deepEqual(
    TOOLS.map((t) => t.name),
    [
      'audit_x509_pem_chain',
      'verify_spki_key_and_csr_match',
      'check_hostname_rfc6125_san',
      'extract_cert_serial_and_spki_pins',
    ]
  );
  for (const tool of TOOLS) {
    assert.ok(tool.description.length >= 40, `${tool.name} description length < 40`);
    assert.equal(tool.inputSchema.type, 'object');
    assert.equal(tool.inputSchema.additionalProperties, false);
    assert.deepEqual(tool.annotations, {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    });
  }
});

test('2. Open-Core boundary check: zero commercial HTML GUI or VibePay code in repository', () => {
  const engineSrc = fs.readFileSync(path.join(projectRoot, 'src', 'engine.mjs'), 'utf8');
  assert.equal(/VibePay|weavefoxVibePayService|createProductionVibePayGate/i.test(engineSrc), false);
  assert.equal(fs.existsSync(path.join(projectRoot, 'index.html')), false);
});

test('3. audit_x509_pem_chain detects scrambled Root -> Intermediate -> Leaf bundle and emits healed Leaf -> Intermediate PEM', async () => {
  const scrambledBundle = [rootPem, intPem, leafPem].join('\n');
  const res = await executeTool('audit_x509_pem_chain', {
    certPem: scrambledBundle,
    referenceTimeIso: '2026-11-29T00:00:00Z',
  });

  assert.equal(res.status, 'BLOCKED');
  assert.equal(res.chainTopology.wasLeafNotFirst, true);
  assert.equal(res.chainTopology.hadBundledRootCa, true);
  const codes = new Set(res.findings.map((f) => f.code));
  assert.ok(codes.has('CHAIN_LEAF_NOT_FIRST'));
  assert.ok(codes.has('CHAIN_CONTAINS_ROOT_CA'));

  // Healed bundle puts Leaf first, Intermediate second, and strips self-signed Root CA
  const healedCheck = await executeTool('audit_x509_pem_chain', {
    certPem: res.autoOrderedFullchainPem,
    referenceTimeIso: '2026-11-29T00:00:00Z',
  });
  assert.equal(healedCheck.status, 'PASS');
  assert.equal(healedCheck.chainTopology.uniqueCertCount, 2);
  assert.equal(healedCheck.orderedCertificates[0].commonName, '*.example.com');
  assert.equal(healedCheck.orderedCertificates[1].commonName, 'CertGuard Intermediate CA R1');
});

test('4. audit_x509_pem_chain detects missing Intermediate CA, weak <2048-bit RSA, SHA-1 signature, and expiry countdown', async () => {
  const weakPair = crypto.generateKeyPairSync('rsa', { modulusLength: 1024, publicExponent: 0x10001 });
  const weakExpiringPem = makeSignedCert({
    serialHex: '99887766554433221100AABB',
    subjectRdns: [['C', 'US'], ['O', 'Legacy Corp'], ['CN', 'legacy.example.com']],
    issuerRdns: intDn,
    notBefore: '2026-01-01T00:00:00Z',
    notAfter: '2026-12-05T00:00:00Z',
    subjectPublicKey: weakPair.publicKey,
    issuerPrivateKey: intPair.privateKey,
    issuerPublicKey: intPair.publicKey,
    hashAlg: 'sha1',
    dnsNames: ['legacy.example.com'],
  });

  const res = await executeTool('audit_x509_pem_chain', {
    certPem: weakExpiringPem,
    referenceTimeIso: '2026-11-29T00:00:00Z',
  });

  const codes = new Set(res.findings.map((f) => f.code));
  assert.ok(codes.has('CHAIN_MISSING_INTERMEDIATE'));
  assert.ok(codes.has('WEAK_PUBLIC_KEY_SIZE'));
  assert.ok(codes.has('WEAK_SIGNATURE_ALG'));
  assert.ok(codes.has('CERT_EXPIRING_SOON'));
  assert.equal(res.leafCertificate.daysRemaining, 6);
});

test('5. verify_spki_key_and_csr_match proves mathematical Cert + CSR + Key parity with ZERO private key scalar leak', async () => {
  const ecKeyDer = new Uint8Array(leafEcPair.privateKey.export({ type: 'pkcs8', format: 'der' }));
  const ecKeyPem = wrapPemBlock('PRIVATE ' + 'KEY', ecKeyDer);
  const jwk = leafEcPair.privateKey.export({ format: 'jwk' });
  const privateScalarHex = bytesToHexUpper(new Uint8Array(Buffer.from(jwk.d, 'base64url')));

  const matchRes = await executeTool('verify_spki_key_and_csr_match', {
    certPem: leafPem,
    keyPem: ecKeyPem,
    csrPem: leafCsrPem,
  });

  assert.equal(matchRes.allProvidedMatched, true);
  assert.equal(matchRes.verdict, 'SPKI_PARITY_VERIFIED');
  assert.equal(matchRes.privateScalarExposed, false);
  assert.equal(matchRes.keyParity.certKeyMatched, true);
  assert.equal(matchRes.keyParity.csrKeyMatched, true);
  assert.equal(matchRes.keyParity.certCsrMatched, true);
  assert.equal(matchRes.privateKeyMetadata.internalConsistent, true);

  const serialized = JSON.stringify(matchRes);
  assert.equal(serialized.includes(privateScalarHex), false, 'Must NEVER leak EC private scalar hex');
  assert.equal(serialized.includes(jwk.d), false, 'Must NEVER leak EC private scalar base64url');
  assert.equal(serialized.includes('PRIVATE ' + 'KEY'), false, 'Must NEVER echo private key PEM block');
});

test('6. verify_spki_key_and_csr_match catches mismatched stale RSA private key against renewed certificate', async () => {
  const staleKeyDer = new Uint8Array(staleRsaPair.privateKey.export({ type: 'pkcs8', format: 'der' }));
  const staleKeyPem = wrapPemBlock('PRIVATE ' + 'KEY', staleKeyDer);

  const mismatchRes = await executeTool('verify_spki_key_and_csr_match', {
    certPem: leafPem,
    keyPem: staleKeyPem,
    csrPem: leafCsrPem,
  });

  assert.equal(mismatchRes.allProvidedMatched, false);
  assert.equal(mismatchRes.keyParity.certKeyMatched, false);
  assert.equal(mismatchRes.keyParity.csrKeyMatched, false);
  assert.equal(mismatchRes.keyParity.certCsrMatched, true);
  assert.ok(mismatchRes.findings.some((f) => f.code === 'KEY_CERT_MISMATCH'));
});

test('7. check_hostname_rfc6125_san catches bare-apex *.example.com and multi-level subdomain wildcard traps', async () => {
  const sanRes = await executeTool('check_hostname_rfc6125_san', {
    certPem: leafPem,
    hostnames: ['api.example.com', 'example.com', 'pay.api.example.com', '10.20.30.40'],
  });

  assert.equal(sanRes.allMatched, false);
  const byHost = new Map(sanRes.results.map((r) => [r.requestedTarget, r]));
  assert.equal(byHost.get('api.example.com').matched, true);
  assert.equal(byHost.get('10.20.30.40').matched, true);
  assert.equal(byHost.get('example.com').matched, false);
  assert.equal(byHost.get('example.com').reasonCode, 'WILDCARD_APEX_TRAP');
  assert.equal(byHost.get('pay.api.example.com').matched, false);
  assert.equal(byHost.get('pay.api.example.com').reasonCode, 'WILDCARD_MULTILEVEL_TRAP');
});

test('8. check_hostname_rfc6125_san catches IP literal wrongly encoded inside dNSName SAN', async () => {
  const wrongIpCert = makeSignedCert({
    serialHex: '11223344556677889900AABB',
    subjectRdns: [['C', 'US'], ['O', 'Internal Mesh'], ['CN', '192.0.2.55']],
    issuerRdns: intDn,
    subjectPublicKey: leafEcPair.publicKey,
    issuerPrivateKey: intPair.privateKey,
    issuerPublicKey: intPair.publicKey,
    wrongIpInDnsNames: ['192.0.2.55'],
  });

  const sanRes = await executeTool('check_hostname_rfc6125_san', {
    certPem: wrongIpCert,
    hostname: '192.0.2.55',
  });
  assert.equal(sanRes.allMatched, false);
  assert.equal(sanRes.results[0].reasonCode, 'IP_IN_DNS_SAN_TRAP');
});

test('9. extract_cert_serial_and_spki_pins extracts contiguous uppercase Hex serial and SHA-256 SPKI pin', async () => {
  const pinRes = await executeTool('extract_cert_serial_and_spki_pins', {
    certPem: [leafPem, intPem].join('\n'),
    includeChain: true,
  });

  assert.equal(pinRes.leaf.serialNumberHexUpper, '47B98C12A09E3301F884DC65221190AA88776655');
  assert.match(pinRes.leaf.spkiPinSha256Base64, /^[A-Za-z0-9+/]{43}=$/);
  assert.match(pinRes.gatewayEnvSnippet, /WECHATPAY_MCH_SERIAL_NO="47B98C12A09E3301F884DC65221190AA88776655"/);
  assert.equal(pinRes.chainCertificates.length, 2);
});

test('10. JSON-RPC handler serves initialize, tools/list, prompts/list, prompts/get, resources/list, and resources/read', async () => {
  const handle = createJsonRpcHandler();

  const init = await handle({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
  assert.equal(init.result.serverInfo.name, 'certguard-mcp');
  assert.ok(init.result.instructions.length >= 40);

  const promptsList = await handle({ jsonrpc: '2.0', id: 2, method: 'prompts/list', params: {} });
  assert.equal(promptsList.result.prompts.length, PROMPTS.length);

  const promptGet = await handle({
    jsonrpc: '2.0',
    id: 3,
    method: 'prompts/get',
    params: { name: 'audit-tls-fullchain-bundle', arguments: { certPath: './certs/fullchain.pem', hostname: 'api.example.com' } },
  });
  assert.match(promptGet.result.messages[0].content.text, /audit_x509_pem_chain/);

  const resList = await handle({ jsonrpc: '2.0', id: 4, method: 'resources/list', params: {} });
  assert.equal(resList.result.resources.length, RESOURCES.length);

  const resRead = await handle({
    jsonrpc: '2.0',
    id: 5,
    method: 'resources/read',
    params: { uri: 'certguard://rules/x509-chain-and-rfc6125-catalog' },
  });
  const parsedCatalog = JSON.parse(resRead.result.contents[0].text);
  assert.ok(parsedCatalog.ruleCount >= 6);
});

test('11. Live child-process stdio server supports both NDJSON and Content-Length LSP framing', async () => {
  // NDJSON roundtrip
  const ndjsonResult = await new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cliBin], { stdio: ['pipe', 'pipe', 'pipe'] });
    let out = '';
    child.stdout.on('data', (d) => {
      out += d.toString('utf8');
      const lines = out.trim().split('\n').filter(Boolean);
      if (lines.length >= 2) {
        child.kill();
        resolve(lines.map((l) => JSON.parse(l)));
      }
    });
    child.on('error', reject);
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} })}\n`);
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} })}\n`);
  });
  assert.equal(ndjsonResult[0].result.serverInfo.name, 'certguard-mcp');
  assert.equal(ndjsonResult[1].result.tools.length, 4);

  // Content-Length roundtrip
  const clResult = await new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [cliBin], { stdio: ['pipe', 'pipe', 'pipe'] });
    let rawBuf = Buffer.alloc(0);
    child.stdout.on('data', (chunk) => {
      rawBuf = Buffer.concat([rawBuf, chunk]);
      const sep = rawBuf.indexOf('\r\n\r\n');
      if (sep !== -1) {
        const hdr = rawBuf.subarray(0, sep).toString('utf8');
        const m = hdr.match(/Content-Length:\s*(\d+)/i);
        if (m && rawBuf.length >= sep + 4 + Number(m[1])) {
          const body = rawBuf.subarray(sep + 4, sep + 4 + Number(m[1])).toString('utf8');
          child.kill();
          resolve(JSON.parse(body));
        }
      }
    });
    child.on('error', reject);
    const reqPayload = Buffer.from(JSON.stringify({ jsonrpc: '2.0', id: 77, method: 'tools/list', params: {} }), 'utf8');
    child.stdin.write(`Content-Length: ${reqPayload.length}\r\n\r\n`);
    child.stdin.write(reqPayload);
  });
  assert.equal(clResult.id, 77);
  assert.equal(clResult.result.tools.length, 4);
});

test('12. CLI --cli and --cert modes return structured exit codes and JSON output', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'certguard-cli-'));
  try {
    const goodPath = path.join(tmpDir, 'fullchain.pem');
    fs.writeFileSync(goodPath, [leafPem, intPem].join('\n'), 'utf8');

    const cliOut = execFileSync(process.execPath, [cliBin, '--cert', goodPath, '--hostname', 'api.example.com', '--json'], {
      encoding: 'utf8',
    });
    const parsed = JSON.parse(cliOut);
    assert.equal(parsed.status, 'PASS');
    assert.equal(parsed.merchantMetadata.serialNumberHex, '47B98C12A09E3301F884DC65221190AA88776655');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('13. GitHub Action passes healthy public .pem bundles and blocks inverted or expiring bundles with ::error annotations', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'certguard-action-'));
  try {
    const certsDir = path.join(tmpDir, 'certs');
    fs.mkdirSync(certsDir, { recursive: true });
    const outPath = path.join(tmpDir, 'github_output.txt');
    const summaryPath = path.join(tmpDir, 'step_summary.md');

    fs.writeFileSync(path.join(certsDir, 'healthy.pem'), [leafPem, intPem].join('\n'), 'utf8');

    let capturedStdout = '';
    const passRun = runGitHubAction({
      argv: ['--workspace', tmpDir, '--paths', 'certs', '--min-days-remaining', '30'],
      env: { GITHUB_OUTPUT: outPath, GITHUB_STEP_SUMMARY: summaryPath },
      stdout: { write: (s) => { capturedStdout += s; } },
      now: new Date('2026-11-29T00:00:00Z'),
    });
    assert.equal(passRun.exitCode, 0);
    assert.equal(passRun.report.passed, true);
    assert.equal(passRun.report.scannedFiles, 1);

    // Add an inverted chain bundle and verify CI gate blocks with ::error
    fs.writeFileSync(path.join(certsDir, 'inverted.crt'), [intPem, leafPem].join('\n'), 'utf8');
    capturedStdout = '';
    const blockRun = runGitHubAction({
      argv: ['--workspace', tmpDir, '--paths', 'certs', '--min-days-remaining', '30'],
      env: {},
      stdout: { write: (s) => { capturedStdout += s; } },
      now: new Date('2026-11-29T00:00:00Z'),
    });
    assert.equal(blockRun.exitCode, 1);
    assert.equal(blockRun.report.passed, false);
    assert.match(capturedStdout, /::error file=certs\/inverted\.crt/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

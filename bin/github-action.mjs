#!/usr/bin/env node
/**
 * certguard-mcp — GitHub Action & Pull-Request CI Gate (`node20`)
 * Audits repository public .pem, .crt, and .cer X.509 certificate bundles for
 * expired/expiring certs, inverted Leaf -> Intermediate CA chains, weak keys,
 * and RFC 6125 SubjectAltName mismatches with GitHub Actions `::error` annotations.
 */
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';
import { auditTlsBundle, extractPemBlocks } from '../src/engine.mjs';

const CERT_EXTS = new Set(['.pem', '.crt', '.cer']);

function parseBool(val, defaultVal = false) {
  if (val === undefined || val === null || String(val).trim() === '') return defaultVal;
  const s = String(val).trim().toLowerCase();
  if (s === 'true' || s === '1' || s === 'yes') return true;
  if (s === 'false' || s === '0' || s === 'no') return false;
  return defaultVal;
}

function escapeCommandData(str) {
  return String(str ?? '')
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A');
}

function escapeCommandProp(str) {
  return escapeCommandData(str).replace(/:/g, '%3A').replace(/,/g, '%2C');
}

export function formatGitHubError({ file, line = 1, col = 1, title, message }) {
  const props = [`file=${escapeCommandProp(file)}`, `line=${Math.max(1, Number(line) || 1)}`];
  if (col && Number(col) > 0) props.push(`col=${Number(col)}`);
  if (title) props.push(`title=${escapeCommandProp(title)}`);
  return `::error ${props.join(',')}::${escapeCommandData(message)}`;
}

function readActionInput(env, hyphenName, fallback = '') {
  const upperHyphen = `INPUT_${hyphenName.toUpperCase()}`;
  const upperUnderscore = `INPUT_${hyphenName.toUpperCase().replace(/-/g, '_')}`;
  if (env[upperHyphen] !== undefined && env[upperHyphen] !== '') return env[upperHyphen];
  if (env[upperUnderscore] !== undefined && env[upperUnderscore] !== '') return env[upperUnderscore];
  return fallback;
}

function discoverCertificateFiles(targetPaths, workspaceDir, ignoreSet) {
  const discovered = [];
  const seenAbs = new Set();

  function walk(absItem, explicitFile) {
    if (!fs.existsSync(absItem)) return;
    const st = fs.statSync(absItem);
    if (st.isDirectory()) {
      const base = path.basename(absItem);
      if (!explicitFile && ignoreSet.has(base)) return;
      for (const entry of fs.readdirSync(absItem, { withFileTypes: true })) {
        if (ignoreSet.has(entry.name)) continue;
        walk(path.join(absItem, entry.name), false);
      }
      return;
    }
    if (!st.isFile() || seenAbs.has(absItem)) return;
    const ext = path.extname(absItem).toLowerCase();
    if (!CERT_EXTS.has(ext) && !explicitFile) return;
    seenAbs.add(absItem);
    discovered.push({ absPath: absItem, explicitFile });
  }

  for (const rawTarget of targetPaths) {
    const abs = path.resolve(workspaceDir, rawTarget);
    walk(abs, true);
  }

  return discovered.sort((a, b) => a.absPath.localeCompare(b.absPath));
}

function writeGitHubOutput(outputFile, kvMap) {
  if (!outputFile) return;
  const lines = [];
  for (const [k, v] of Object.entries(kvMap)) {
    const str = String(v ?? '');
    if (str.includes('\n')) {
      const delim = 'EOF_CERTGUARD_MCP';
      lines.push(`${k}<<${delim}`, str, delim);
    } else {
      lines.push(`${k}=${str}`);
    }
  }
  fs.appendFileSync(outputFile, `${lines.join('\n')}\n`, 'utf8');
}

function writeStepSummary(summaryFile, report) {
  if (!summaryFile) return;
  const md = [];
  md.push(`## CertGuard X.509 Certificate CI Gate (${report.passed ? 'PASSED' : 'BLOCKED'})`);
  md.push('');
  md.push('| Metric | Value |');
  md.push('| :--- | ---: |');
  md.push(`| Audited Certificate Bundles | ${report.scannedFiles} |`);
  md.push(`| Blocking Issues | ${report.blockingIssues} |`);
  md.push(`| Expiring / Expired Certificates | ${report.expiringCerts} |`);
  md.push(
    `| Lowest Days Remaining | ${report.lowestDaysRemaining === null ? 'N/A' : `${report.lowestDaysRemaining}d`} |`
  );
  md.push('');

  if (report.findings.length > 0) {
    md.push('### Certificate Findings');
    md.push('');
    md.push('| File | Severity | Code | Summary | Remediation |');
    md.push('| :--- | :--- | :--- | :--- | :--- |');
    for (const f of report.findings) {
      md.push(`| \`${f.file}\` | **${f.severity}** | \`${f.code}\` | ${f.title} | ${f.remedy} |`);
    }
    md.push('');
  }

  fs.appendFileSync(summaryFile, `${md.join('\n')}\n`, 'utf8');
}

export function runGitHubAction({
  argv = process.argv.slice(2),
  env = process.env,
  stdout = process.stdout,
  stderr = process.stderr,
  now = new Date(),
} = {}) {
  let workspaceDir = env.GITHUB_WORKSPACE ? path.resolve(env.GITHUB_WORKSPACE) : process.cwd();
  let rawPaths = readActionInput(env, 'paths', '.');
  let minDaysRemaining = Number(readActionInput(env, 'min-days-remaining', '30'));
  if (!Number.isFinite(minDaysRemaining)) minDaysRemaining = 30;
  let hostname = readActionInput(env, 'hostname', '').trim();
  let requireIntermediate = parseBool(readActionInput(env, 'require-intermediate', 'false'), false);
  let failOnExpiring = parseBool(readActionInput(env, 'fail-on-expiring', 'true'), true);
  let rawIgnore = readActionInput(env, 'ignore', 'node_modules,.git,dist,build,coverage,vendor,test,tests');
  let jsonOnly = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--workspace') workspaceDir = path.resolve(argv[++i]);
    else if (arg === '--paths') rawPaths = argv[++i] || '.';
    else if (arg === '--min-days-remaining') minDaysRemaining = Number(argv[++i] || '30');
    else if (arg === '--hostname') hostname = String(argv[++i] || '').trim();
    else if (arg === '--require-intermediate') requireIntermediate = true;
    else if (arg === '--no-fail-on-expiring') failOnExpiring = false;
    else if (arg === '--ignore') rawIgnore = argv[++i] || '';
    else if (arg === '--json') jsonOnly = true;
  }

  const ignoreSet = new Set(
    rawIgnore
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
  );
  const targetList = rawPaths
    .split(/[\n,\s]+/)
    .map((s) => s.trim())
    .filter(Boolean);

  const candidates = discoverCertificateFiles(targetList.length > 0 ? targetList : ['.'], workspaceDir, ignoreSet);

  let scannedFiles = 0;
  let blockingIssues = 0;
  let expiringCerts = 0;
  let lowestDaysRemaining = null;
  const allFindings = [];
  const fileSummaries = [];

  for (const item of candidates) {
    const rawText = fs.readFileSync(item.absPath, 'utf8');
    const blocks = extractPemBlocks(rawText);
    const certBlocks = blocks.filter(
      (b) =>
        !b.isEncryptedHeader &&
        (b.label === 'CERTIFICATE' ||
          b.label === 'TRUSTED CERTIFICATE' ||
          b.label === 'X509 CERTIFICATE' ||
          (item.explicitFile && (b.label === 'DER_BASE64' || b.label === 'DER_BINARY')))
    );
    if (certBlocks.length === 0) continue;

    scannedFiles += 1;
    const relFile = path.relative(workspaceDir, item.absPath).replace(/\\/g, '/') || path.basename(item.absPath);

    const audit = auditTlsBundle({
      certInput: rawText,
      hostname,
      now,
    });

    for (const c of audit.chain.orderedChain) {
      if (lowestDaysRemaining === null || c.daysRemaining < lowestDaysRemaining) {
        lowestDaysRemaining = c.daysRemaining;
      }
      if (c.isExpired || c.daysRemaining <= minDaysRemaining) {
        expiringCerts += 1;
      }
    }

    const fileFindings = [];
    for (const f of audit.findings) {
      if (f.code === 'CHAIN_MISSING_INTERMEDIATE' && !requireIntermediate) {
        continue;
      }
      if (f.code === 'CERT_EXPIRING_SOON') {
        // Handled uniformly via custom minDaysRemaining check below
        continue;
      }
      fileFindings.push({
        file: relFile,
        code: f.code,
        severity: f.severity,
        title: f.titleEn,
        detail: f.detailEn,
        remedy: f.remedyEn,
      });
    }

    for (const c of audit.chain.orderedChain) {
      if (!c.isExpired && c.daysRemaining <= minDaysRemaining) {
        const sev = failOnExpiring ? 'HIGH' : 'MEDIUM';
        fileFindings.push({
          file: relFile,
          code: 'CERT_EXPIRING_THRESHOLD',
          severity: sev,
          title: `Certificate (${c.subject.CN || c.subject.text}) expires in ${c.daysRemaining} day(s) (<= ${minDaysRemaining}d threshold)`,
          detail: `notAfter is ${c.notAfter} (${c.daysRemaining} days remaining).`,
          remedy: `Rotate certificate bundle before ${c.notAfter}.`,
        });
      }
    }

    for (const ff of fileFindings) {
      allFindings.push(ff);
      const isBlocking = ff.severity === 'CRITICAL' || ff.severity === 'HIGH';
      if (isBlocking) {
        blockingIssues += 1;
        if (!jsonOnly) {
          stdout.write(
            `${formatGitHubError({
              file: ff.file,
              line: 1,
              title: `[CertGuard ${ff.code}] ${ff.title}`,
              message: `${ff.detail} Fix: ${ff.remedy}`,
            })}\n`
          );
        }
      }
    }

    fileSummaries.push({
      file: relFile,
      certCount: audit.chain.uniqueCertCount,
      leafSubject: audit.leafCert?.subject?.text || null,
      leafSerialHex: audit.leafCert?.serialNumberHex || null,
      daysRemaining: audit.leafCert?.daysRemaining ?? null,
      findingsCount: fileFindings.length,
    });
  }

  const passed = blockingIssues === 0;
  const report = {
    passed,
    scannedFiles,
    blockingIssues,
    expiringCerts,
    lowestDaysRemaining,
    minDaysRemaining,
    files: fileSummaries,
    findings: allFindings,
  };

  writeGitHubOutput(env.GITHUB_OUTPUT, {
    'scanned-files': String(scannedFiles),
    'blocking-issues': String(blockingIssues),
    'expiring-certs': String(expiringCerts),
    'lowest-days-remaining': lowestDaysRemaining === null ? '' : String(lowestDaysRemaining),
    passed: passed ? 'true' : 'false',
    'report-json': JSON.stringify(report),
  });

  writeStepSummary(env.GITHUB_STEP_SUMMARY, report);

  if (jsonOnly) {
    stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    stdout.write(
      `[CertGuard Action] Scanned ${scannedFiles} certificate bundle(s) · Blocking issues: ${blockingIssues} · Status: ${passed ? 'PASSED' : 'BLOCKED'}\n`
    );
  }

  return { exitCode: passed ? 0 : 1, report };
}

const isDirectMain =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isDirectMain) {
  try {
    const { exitCode } = runGitHubAction();
    process.exit(exitCode);
  } catch (err) {
    console.error(err?.message || String(err));
    process.exit(1);
  }
}

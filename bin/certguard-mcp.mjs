#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { auditTlsBundle } from '../src/engine.mjs';
import { SERVER_VERSION, TOOLS, executeTool, startStdioServer } from '../src/mcpServer.mjs';

const args = process.argv.slice(2);

if (args.includes('--help') || args.includes('-h')) {
  console.log(
    [
      `certguard-mcp v${SERVER_VERSION} — Offline X.509 Chain, SPKI Key Parity & RFC 6125 SAN MCP Server & CLI`,
      '',
      'Usage:',
      '  certguard-mcp                                                  Start MCP stdio server (NDJSON + Content-Length)',
      '  certguard-mcp --list                                           List available MCP tool schemas',
      '  certguard-mcp --cli <tool> [jsonArgs]                          Invoke one MCP tool directly and print JSON',
      '  certguard-mcp --cert <pemFile> [--hostname <h>] [--strict]     Audit X.509 bundle (exits 2 on blocking issues)',
      '  certguard-mcp --version                                        Print version',
      '',
    ].join('\n')
  );
  process.exit(0);
}

if (args.includes('--version') || args.includes('-v')) {
  console.log(SERVER_VERSION);
  process.exit(0);
}

if (args.includes('--list')) {
  console.log(JSON.stringify(TOOLS, null, 2));
  process.exit(0);
}

const cliIdx = args.indexOf('--cli');
if (cliIdx !== -1) {
  const toolName = args[cliIdx + 1];
  const rawJson = args[cliIdx + 2] || '{}';
  if (!toolName) {
    console.error('Missing tool name after --cli');
    process.exit(1);
  }
  let parsed;
  try {
    parsed = JSON.parse(rawJson);
  } catch (err) {
    console.error(`Invalid JSON arguments: ${err.message}`);
    process.exit(1);
  }
  executeTool(toolName, parsed)
    .then((res) => {
      console.log(JSON.stringify(res, null, 2));
    })
    .catch((err) => {
      console.error(err?.message || String(err));
      process.exit(1);
    });
} else if (args.includes('--cert') || args.includes('-c')) {
  let certFile = null;
  let keyFile = null;
  let csrFile = null;
  let hostname = '';
  let strict = false;
  let jsonOut = false;

  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--cert' || a === '-c') certFile = args[++i] || null;
    else if (a === '--key' || a === '-k') keyFile = args[++i] || null;
    else if (a === '--csr') csrFile = args[++i] || null;
    else if (a === '--hostname' || a === '-H') hostname = args[++i] || '';
    else if (a === '--strict') strict = true;
    else if (a === '--json') jsonOut = true;
  }

  if (!certFile) {
    console.error('Missing --cert <file>.');
    process.exit(1);
  }

  try {
    const certRaw = fs.readFileSync(path.resolve(certFile), 'utf8');
    const keyRaw = keyFile ? fs.readFileSync(path.resolve(keyFile), 'utf8') : '';
    const csrRaw = csrFile ? fs.readFileSync(path.resolve(csrFile), 'utf8') : '';

    const audit = auditTlsBundle({
      certInput: certRaw,
      keyInput: keyRaw,
      csrInput: csrRaw,
      hostname,
    });

    const blocking =
      audit.counts.CRITICAL > 0 ||
      audit.counts.HIGH > 0 ||
      (strict && (audit.counts.MEDIUM > 0 || audit.counts.LOW > 0));

    const safeReport = {
      status: blocking ? 'BLOCKED' : audit.status,
      safetyScore: audit.safetyScore,
      counts: audit.counts,
      keyParity: audit.keyParity,
      sanVerdict: audit.sanVerdict,
      merchantMetadata: audit.merchantMetadata,
      findings: audit.findings.map((f) => ({
        code: f.code,
        severity: f.severity,
        title: f.titleEn,
        detail: f.detailEn,
      })),
    };

    if (jsonOut) {
      console.log(JSON.stringify(safeReport, null, 2));
    } else {
      console.log(
        `[CertGuard] ${path.basename(certFile)} · Status: ${safeReport.status} · Score: ${audit.safetyScore}/100`
      );
      for (const f of safeReport.findings) {
        console.log(`  [${f.severity}] ${f.code}: ${f.title}`);
      }
    }
    process.exit(blocking ? 2 : 0);
  } catch (err) {
    console.error(err?.message || String(err));
    process.exit(1);
  }
} else {
  startStdioServer();
}

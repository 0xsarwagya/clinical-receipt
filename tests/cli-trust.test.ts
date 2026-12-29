import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { disclose } from "../src/disclosure/disclose.js";
import type { ReceiptSigner } from "../src/signing/signer.js";
import {
  createEcdsaP256Signer,
  createEd25519Signer,
  exportVerificationKey,
} from "../src/signing/webcrypto.js";
import { buildFullRun } from "./fixtures.js";

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const UNSUPPORTED_JWK = { kty: "RSA", n: "AQAB", e: "AQAB" };
const directory = mkdtempSync(path.join(tmpdir(), "clinical-trust-"));

function fixture(name: string): string {
  return path.join(directory, name);
}

function writeFixture(name: string, content: unknown): void {
  writeFileSync(fixture(name), JSON.stringify(content));
}

function run(...args: string[]) {
  return spawnSync(process.execPath, [CLI, ...args], {
    encoding: "utf8",
    cwd: directory,
  });
}

async function writeSignedArtifacts(name: string, signers: ReceiptSigner[]) {
  const receipt = await (await buildFullRun()).finalize({ signers });
  writeFixture(`${name}.json`, receipt);
  writeFixture(`${name}.pkg.json`, await disclose(receipt, { events: ["output.*"] }));
}

beforeAll(async () => {
  const clinic = await createEd25519Signer({ generate: true });
  const attacker = await createEd25519Signer({ generate: true });
  const colleague = await createEcdsaP256Signer({ generate: true });
  await writeSignedArtifacts("clinic", [clinic]);
  await writeSignedArtifacts("attacker", [attacker]);
  await writeSignedArtifacts("unsigned", []);
  const clinicJwk = exportVerificationKey(clinic);
  const colleagueJwk = exportVerificationKey(colleague);
  writeFixture("key.json", clinicJwk);
  writeFixture("jwks.json", { keys: [colleagueJwk, clinicJwk] });
  writeFixture("jwks-mixed.json", { keys: [UNSUPPORTED_JWK, null, clinicJwk] });
  writeFixture("jwks-unsupported.json", { keys: [UNSUPPORTED_JWK] });
  writeFixture("jwks-empty.json", { keys: [] });
  writeFixture("jwks-malformed.json", { keys: clinicJwk });
});

afterAll(() => rmSync(directory, { recursive: true, force: true }));

const commands: Array<[string, string[], string]> = [
  ["verify", ["verify"], ".json"],
  ["verify --disclosure", ["verify", "--disclosure"], ".pkg.json"],
  ["fhir verify", ["fhir", "verify"], ".json"],
];

describe.each(commands)("CLI %s: signer trust", (_name, command, extension) => {
  it.each([
    ["clinic", 0],
    ["attacker", 1],
    ["unsigned", 1],
  ])("with --key, %s exits %i", (signer, exitCode) => {
    const result = run(...command, signer + extension, "--key", "key.json");
    expect(result.status).toBe(exitCode);
  });

  it("with --key, prints that a stranger's receipt is not trusted", () => {
    const result = run(...command, `attacker${extension}`, "--key", "key.json");
    expect(result.stdout).toContain("trusted: false");
  });

  it("with --key --json, an untrusted receipt still exits 1", () => {
    const result = run(...command, `attacker${extension}`, "--json", "--key", "key.json");
    expect(result.status).toBe(1);
  });

  it("without --key, an intact receipt exits 0", () => {
    expect(run(...command, `attacker${extension}`).status).toBe(0);
  });

  it("without --key, says that no signer was checked", () => {
    const result = run(...command, `unsigned${extension}`);
    expect(result.stdout).toContain("no signer was checked");
  });
});

describe("CLI flags", () => {
  it.each([
    ["verify --keys", ["verify", "attacker.json", "--keys", "key.json"], "--keys"],
    ["verify -k", ["verify", "attacker.json", "-k", "key.json"], "-k"],
    ["verify --key=", ["verify", "attacker.json", "--key=key.json"], "--key"],
    ["verify --resource", ["verify", "clinic.json", "--resource", "a=b"], "--resource"],
    ["inspect", ["inspect", "clinic.json", "--key", "key.json"], "--key"],
    ["diff", ["diff", "clinic.json", "clinic.json", "--jsn"], "--jsn"],
    ["disclose", ["disclose", "clinic.json", "--event", "*", "--redcat", "*"], "--redcat"],
    ["fhir inspect", ["fhir", "inspect", "clinic.json", "--key", "key.json"], "--key"],
    ["fhir verify", ["fhir", "verify", "clinic.json", "--disclosure"], "--disclosure"],
    ["fhir diff", ["fhir", "diff", "clinic.json", "clinic.json", "--out", "x"], "--out"],
  ])("%s: an unknown flag exits 2 and is named", (_name, args, flag) => {
    const result = run(...args);
    expect([result.status, result.stderr]).toEqual([
      2,
      expect.stringContaining(`unknown flag ${flag}`),
    ]);
  });

  it.each([
    ["verify --key", ["verify", "attacker.json", "--key"], "--key"],
    ["verify --key --json", ["verify", "attacker.json", "--key", "--json"], "--key"],
    ["fhir verify --key", ["fhir", "verify", "attacker.json", "--key"], "--key"],
    ["fhir verify --resource", ["fhir", "verify", "clinic.json", "--resource"], "--resource"],
    ["disclose --event", ["disclose", "clinic.json", "--event"], "--event"],
    ["disclose --redact", ["disclose", "clinic.json", "--event", "*", "--redact"], "--redact"],
    ["disclose --out", ["disclose", "clinic.json", "--event", "*", "--out"], "--out"],
  ])("%s: a missing value exits 2 and is named", (_name, args, flag) => {
    const result = run(...args);
    expect([result.status, result.stderr]).toEqual([
      2,
      expect.stringContaining(`${flag} needs a value`),
    ]);
  });
});

describe("CLI --key with a JWKS file", () => {
  it.each([
    ["trusts a receipt signed by any key in the set", "clinic.json", "jwks.json", 0],
    ["rejects a receipt signed by no key in the set", "attacker.json", "jwks.json", 1],
    ["skips unusable keys beside a usable one", "clinic.json", "jwks-mixed.json", 0],
    ["refuses a set with no usable key", "clinic.json", "jwks-unsupported.json", 2],
    ["refuses an empty set", "clinic.json", "jwks-empty.json", 2],
    ["refuses a set whose keys are not a list", "clinic.json", "jwks-malformed.json", 2],
  ])("%s", (_name, receipt, keyFile, exitCode) => {
    expect(run("verify", receipt, "--key", keyFile).status).toBe(exitCode);
  });

  it("says which key of the set it skipped", () => {
    const result = run("verify", "clinic.json", "--key", "jwks-mixed.json");
    expect(result.stderr).toContain("skipped key 1 of jwks-mixed.json");
  });
});

it("CLI verify --disclosure: a changed leaf list exits 1", async () => {
  const pkg = JSON.parse(readFileSync(fixture("clinic.pkg.json"), "utf8"));
  pkg.leaves[1] = pkg.leaves[0];
  writeFixture("changed-leaves.pkg.json", pkg);
  const result = run("verify", "--disclosure", "changed-leaves.pkg.json", "--key", "key.json");
  expect(result.status).toBe(1);
});

describe("CLI extra arguments", () => {
  it.each([
    ["verify", ["verify", "clinic.json", "attacker.json", "--key", "key.json"]],
    ["verify --disclosure", ["verify", "--disclosure", "clinic.pkg.json", "attacker.pkg.json"]],
    ["inspect", ["inspect", "clinic.json", "attacker.json"]],
    ["diff", ["diff", "clinic.json", "clinic.json", "attacker.json"]],
    ["disclose", ["disclose", "clinic.json", "attacker.json", "--event", "*"]],
    ["fhir inspect", ["fhir", "inspect", "clinic.json", "attacker.json"]],
    ["fhir verify", ["fhir", "verify", "clinic.json", "attacker.json"]],
    ["fhir diff", ["fhir", "diff", "clinic.json", "clinic.json", "attacker.json"]],
  ])("%s exits 2 and says so", (_name, args) => {
    const result = run(...args);
    expect([result.status, result.stderr]).toEqual([
      2,
      expect.stringContaining("too many arguments"),
    ]);
  });
});

describe("CLI unreadable files", () => {
  const SECRET = "JaneDoe";
  const commandsReadingBrokenFile: Array<[string, string[]]> = [
    ["verify", ["verify", "broken.json"]],
    ["verify --disclosure", ["verify", "--disclosure", "broken.json"]],
    ["verify --key", ["verify", "clinic.json", "--key", "broken.json"]],
    ["inspect", ["inspect", "broken.json"]],
    ["diff", ["diff", "clinic.json", "broken.json"]],
    ["disclose", ["disclose", "broken.json", "--event", "*"]],
    ["fhir inspect", ["fhir", "inspect", "broken.json"]],
    ["fhir verify", ["fhir", "verify", "broken.json"]],
    ["fhir verify --resource", ["fhir", "verify", "clinic.json", "--resource", "Patient/1=broken.json"]],
    ["fhir diff", ["fhir", "diff", "broken.json", "clinic.json"]],
  ];

  beforeAll(() => writeFileSync(fixture("broken.json"), SECRET));

  describe.each([
    ["", []],
    [" --json", ["--json"]],
  ])("a file that is not JSON%s", (_suffix, extraFlags) => {
    it.each(commandsReadingBrokenFile)("%s never prints its contents", (_name, args) => {
      const result = run(...args, ...extraFlags);
      expect(result.stdout + result.stderr).not.toContain(SECRET);
    });
  });

  it.each(commandsReadingBrokenFile)("%s exits 2 and names the file", (_name, args) => {
    const result = run(...args);
    expect([result.status, result.stderr]).toEqual([
      2,
      "could not read broken.json: not valid JSON\n",
    ]);
  });

  it("says when a file is missing", () => {
    expect(run("inspect", "missing.json").stderr).toContain("ENOENT");
  });
});

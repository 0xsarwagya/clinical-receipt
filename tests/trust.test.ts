import { beforeAll, describe, expect, it } from "vitest";

import { disclose } from "../src/disclosure/disclose.js";
import type { ClinicalReceipt } from "../src/recorder/receipt.js";
import type { ReceiptSigner } from "../src/signing/signer.js";
import {
  createEd25519Signer,
  exportVerificationKey,
  importVerificationKey,
  type VerificationKey,
} from "../src/signing/webcrypto.js";
import { verifyDisclosure } from "../src/verify/disclosure.js";
import { verifyFHIR } from "../src/verify/fhir.js";
import { verifyReceipt, type VerifyOptions } from "../src/verify/receipt.js";
import type { VerificationReport } from "../src/verify/report.js";
import { buildFullRun } from "./fixtures.js";

type Verifier = (
  receipt: ClinicalReceipt,
  options: VerifyOptions,
) => Promise<VerificationReport>;

const verifiers: Array<[string, Verifier]> = [
  ["verifyReceipt", verifyReceipt],
  [
    "verifyDisclosure",
    async (receipt, options) =>
      verifyDisclosure(await disclose(receipt, { events: ["output.*"] }), options),
  ],
  ["verifyFHIR", verifyFHIR],
];

let clinic: ReceiptSigner;
let attacker: ReceiptSigner;
let clinicKey: VerificationKey;

beforeAll(async () => {
  const clinicSigner = await createEd25519Signer({ generate: true });
  clinic = clinicSigner;
  clinicKey = await importVerificationKey(exportVerificationKey(clinicSigner));
  attacker = await createEd25519Signer({ generate: true });
});

async function receiptSignedBy(...signers: ReceiptSigner[]): Promise<ClinicalReceipt> {
  return (await buildFullRun()).finalize({ signers });
}

describe.each(verifiers)("%s: trusted", (_name, verify) => {
  it("is true when a supplied key signed it", async () => {
    const report = await verify(await receiptSignedBy(clinic), { keys: [clinicKey] });
    expect(report.trusted).toBe(true);
  });

  it("is false for an unsigned receipt that is still intact", async () => {
    const report = await verify(await receiptSignedBy(), { keys: [clinicKey] });
    expect(report).toMatchObject({ ok: true, trusted: false });
  });

  it("is false for a stranger's embedded key on an intact receipt", async () => {
    const report = await verify(await receiptSignedBy(attacker), { keys: [clinicKey] });
    expect(report).toMatchObject({ ok: true, trusted: false });
  });

  it("is true when a trusted signature sits beside an unknown one", async () => {
    const receipt = await receiptSignedBy(attacker, clinic);
    const report = await verify(receipt, { keys: [clinicKey] });
    expect(report.trusted).toBe(true);
  });

  it("is false when a failed signature sits beside a trusted one", async () => {
    const receipt = await receiptSignedBy(attacker, clinic);
    const [strangerRecord, clinicRecord] = receipt.signatures;
    const tampered = {
      ...receipt,
      signatures: [
        { ...strangerRecord!, signature: clinicRecord!.signature },
        clinicRecord!,
      ],
    };
    const report = await verify(tampered, { keys: [clinicKey] });
    expect(report).toMatchObject({ ok: false, trusted: false });
  });

  it("is false when no key was supplied", async () => {
    const report = await verify(await receiptSignedBy(clinic), {});
    expect(report.trusted).toBe(false);
  });

  it("warns that no signer was checked when no key was supplied", async () => {
    const report = await verify(await receiptSignedBy(), {});
    expect(report.warnings.map(({ code }) => code)).toContain("SIGNER_NOT_CHECKED");
  });

  it("does not warn that no signer was checked when a key was supplied", async () => {
    const report = await verify(await receiptSignedBy(), { keys: [clinicKey] });
    expect(report.warnings.map(({ code }) => code)).not.toContain("SIGNER_NOT_CHECKED");
  });
});

it("verifyReceipt: a changed event is not trusted even when the root signature holds", async () => {
  const receipt = structuredClone(await receiptSignedBy(clinic));
  const embedded = receipt.events.find(({ payload }) => payload.mode === "embedded")!;
  embedded.payload.value = { changed: true };
  const report = await verifyReceipt(receipt, { keys: [clinicKey] });
  expect(report).toMatchObject({
    trusted: false,
    signatures: [{ status: "verified" }],
  });
});

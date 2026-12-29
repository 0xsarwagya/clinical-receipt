import { createRequire } from "node:module";
import { expect, it } from "vitest";

const require = createRequire(import.meta.url);
const canRequireEsModules = Boolean(
  (process.features as { require_module?: boolean }).require_module,
);

it.skipIf(!canRequireEsModules).each([
  ["@0xsarwagya/clinical-receipt", "createReceipt"],
  ["@0xsarwagya/clinical-receipt/verify", "verifyReceipt"],
  ["@0xsarwagya/clinical-receipt/fhir", "verifyFHIR"],
])("require(%s) loads the built package", (specifier, exportName) => {
  expect(require(specifier)).toHaveProperty(exportName);
});

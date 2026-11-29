import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { qrMatrix } from "./qrcode.ts";

// These synthetic matrices were independently decoded with ZXing.
test("UTF-8 and version boundaries produce decodable QR matrices", () => {
  const cases = [
    ["x", 1, "121db62ec1d27ca1693236ce05883db08bc1644d66d9f8708a096430541f10b9"],
    ["fixture-测试-123", 2, "88e5c7143ba2086f02520b239404aa0788c53ef4dc342793841ac0238c8c251d"],
    ["x".repeat(140), 7, "c23ae110c6b0c2104270ce3c010cc67dfb6305a5141669669bbd702ba63a1bbe"],
    ["x".repeat(230), 10, "d9b3314c6d90fa20a4a6bccd104134715c14bcbaabe51083628c8112db4c90ca"],
    ["x".repeat(1900), 32, "bf7bcb4cf5b000edd69d270a8061279ef3efaaf8e793f56cafeaad72bf498582"],
    ["x".repeat(2900), 40, "ad18a4019e534651299e3d50b221087ab515dc8fa5b762f67cc9313b8de4180b"],
  ];
  for (const [text, version, expected] of cases) {
    const matrix = qrMatrix(text);
    assert.equal(matrix.length, 17 + 4 * version);
    assert.equal(createHash("sha256").update(matrix.flat().map(Number).join("")).digest("hex"), expected);
  }
});

test("rejects links exceeding the maximum UTF-8 byte capacity", () => {
  assert.equal(qrMatrix("x".repeat(2952)).length, 177);
  assert.throws(() => qrMatrix("x".repeat(2953)), RangeError);
});

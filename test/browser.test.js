// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync, readdirSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { leafHash } from "../src/merkle.js";

/**
 * "Runs in the browser" is a claim that rots the moment someone adds a
 * convenient import, so it is asserted two ways: structurally, that no module
 * names a Node built-in outside the one guarded branch, and functionally, that
 * the package computes a correct hash in a process where `process` does not
 * exist and only WebCrypto is available.
 */

const sourceDirectory = new URL("../src/", import.meta.url);

/** @returns {[string, string][]} name and contents of every source module */
function sources() {
  return readdirSync(fileURLToPath(sourceDirectory))
    .filter((name) => name.endsWith(".js"))
    .map((name) => [name, readFileSync(fileURLToPath(new URL(name, sourceDirectory)), "utf8")]);
}

/**
 * Source with comments removed.
 *
 * These checks are about what the code *does*, and the documentation here
 * necessarily names the things it explains — why `Buffer` is avoided, why the
 * Node import is guarded. Matching on prose would make the file impossible to
 * document accurately, and the fix would be to stop explaining rather than to
 * stop using the global, which is the wrong incentive.
 *
 * Block comments and whole-line `//` comments only: a trailing `//` is left
 * alone so a URL inside a string cannot be mistaken for a comment.
 *
 * @param {string} code
 * @returns {string}
 */
function withoutComments(code) {
  return code.replace(/\/\*[\s\S]*?\*\//g, " ").replace(/^\s*\/\/.*$/gm, " ");
}

test("no module statically imports a Node built-in", () => {
  for (const [name, source] of sources()) {
    const code = withoutComments(source);
    assert.equal(
      /^\s*import[^;]*from\s*["']node:/m.test(code),
      false,
      `${name} statically imports a Node built-in, so it cannot load in a browser`
    );
  }
});

test("only the crypto adapter imports a node: specifier, and only in its guarded branch", () => {
  // Matches a module specifier — quoted — rather than the bare substring, so
  // prose like "interior node:" in a comment is not mistaken for an import.
  const specifier = /["']node:[a-z/]+["']/;

  for (const [name, source] of sources()) {
    if (name === "hash.js") continue;
    assert.equal(specifier.test(withoutComments(source)), false, `${name} imports a node: module`);
  }

  const adapter = sources().find(([name]) => name === "hash.js")?.[1] ?? "";
  assert.match(adapter, /globalThis\.process\?\.versions\?\.node/, "the Node branch is not feature-detected");
  assert.match(adapter, /await import\("node:crypto"\)/, "the Node import is not dynamic");
});

test("no module uses a Node global", () => {
  // Whole-identifier matches. `Buffer` is a Node global that must not appear;
  // `BufferSource` is a Web IDL type name that legitimately may, and a prefix
  // match would conflate the two.
  const forbidden = [
    [/\bBuffer\b/, "Buffer"],
    [/\b__dirname\b/, "__dirname"],
    [/\b__filename\b/, "__filename"],
    [/\brequire\s*\(/, "require()"]
  ];

  for (const [name, source] of sources()) {
    const code = withoutComments(source);
    for (const [pattern, label] of forbidden) {
      assert.equal(
        /** @type {RegExp} */ (pattern).test(code),
        false,
        `${name} uses ${label}, which does not exist in a browser`
      );
    }
  }
});

test("the package hashes correctly with no process global and only WebCrypto", () => {
  // A child process, because removing `process` breaks the test runner itself.
  // `process` is restored only after the digest has been resolved and used, so
  // the WebCrypto branch is the one that ran.
  const entry = fileURLToPath(new URL("../src/merkle.js", import.meta.url));
  const script = `
    const realProcess = globalThis.process;
    globalThis.process = undefined;

    const { leafHash } = await import(${JSON.stringify(entry)});
    const hash = await leafHash({ b: 2, a: 1 });
    const hex = Array.from(hash, (byte) => byte.toString(16).padStart(2, "0")).join("");

    globalThis.process = realProcess;
    process.stdout.write(hex);
  `;

  const out = execFileSync(process.execPath, ["--input-type=module", "-e", script], {
    encoding: "utf8"
  });

  assert.match(out, /^[0-9a-f]{64}$/, "the browser path did not produce a SHA-256 hash");
  return leafHash({ b: 2, a: 1 }).then((viaNode) => {
    const expected = Array.from(viaNode, (byte) => byte.toString(16).padStart(2, "0")).join("");
    assert.equal(out, expected, "WebCrypto and node:crypto disagree on the same leaf");
  });
});

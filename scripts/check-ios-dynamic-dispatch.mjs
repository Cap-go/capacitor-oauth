#!/usr/bin/env node
/**
 * App Store Review Guideline 2.5.2 guard (iOS dynamic dispatch).
 *
 * Apple rejects apps whose binaries look up classes or selectors from strings at
 * runtime, call raw IMPs, swizzle methods, or load symbols dynamically. Plugins
 * ship inside customer apps, so one of these calls can get every app that uses
 * the plugin rejected in review.
 *
 * This script fails when shipped iOS sources (ios/, excluding tests) contain a
 * banned pattern. Use typed public APIs instead, guarded by `#if canImport(...)`,
 * `#if compiler(>=X)` and `if #available(iOS X, *)` when an API is new.
 *
 * Escape hatch (needs maintainer review): put
 *   // appstore-2.5.2-allow: <reason>
 * on the offending line or on the line right above it.
 *
 * Usage:
 *   node scripts/check-ios-dynamic-dispatch.mjs
 *   node scripts/check-ios-dynamic-dispatch.mjs --dir path/to/plugin
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const SKIP_DIRS = new Set([
  "node_modules",
  "dist",
  "build",
  ".build",
  "Pods",
  "DerivedData",
  ".swiftpm",
  ".git",
  "Tests",
  "example-app",
]);

const EXTS = new Set([".swift", ".m", ".mm", ".h", ".c", ".cc", ".cpp"]);

const ALLOW = /appstore-2\.5\.2-allow:\s*\S/;

/** @type {{ id: string, pattern: RegExp, hint: string }[]} */
const RULES = [
  { id: "NSClassFromString", pattern: /\bNSClassFromString\s*\(/, hint: "reference the class directly; use #if canImport(Module) for optional SDKs" },
  { id: "NSSelectorFromString", pattern: /\bNSSelectorFromString\s*\(/, hint: "call the typed method; use #selector(...) only for public @objc targets" },
  { id: "Selector(string)", pattern: /\bSelector\s*\(\s*\(?\s*"/, hint: "use #selector(...) on a public API or call the method directly" },
  { id: "objc_getClass", pattern: /\bobjc_(?:getClass|lookUpClass|getMetaClass)\s*\(/, hint: "reference the class directly" },
  { id: "class_getClassMethod", pattern: /\bclass_getClassMethod\s*\(/, hint: "call the typed class method" },
  { id: "class_getInstanceMethod", pattern: /\bclass_getInstanceMethod\s*\(/, hint: "call the typed instance method" },
  { id: "class_getMethodImplementation", pattern: /\bclass_getMethodImplementation\s*\(/, hint: "call the typed method" },
  { id: "method_getImplementation", pattern: /\bmethod_getImplementation\s*\(/, hint: "call the typed method instead of casting an IMP" },
  { id: "method_exchangeImplementations", pattern: /\bmethod_exchangeImplementations\s*\(/, hint: "no swizzling: use delegates, subclasses or public hooks" },
  { id: "method_setImplementation", pattern: /\bmethod_setImplementation\s*\(/, hint: "no swizzling: use delegates, subclasses or public hooks" },
  { id: "class_replaceMethod", pattern: /\bclass_replaceMethod\s*\(/, hint: "no swizzling: use delegates, subclasses or public hooks" },
  { id: "objc_msgSend", pattern: /\bobjc_msgSend\w*\b/, hint: "call the typed method" },
  { id: "performSelector", pattern: /\bperformSelector\w*\s*[:(]/, hint: "call the typed method" },
  { id: "perform(NSSelectorFromString)", pattern: /\.perform\s*\(\s*(?:NSSelectorFromString|Selector\s*\()/, hint: "call the typed method" },
  { id: "responds(to: NSSelectorFromString)", pattern: /\b(?:responds|instancesRespond)\s*\(\s*to:\s*(?:NSSelectorFromString|Selector\s*\()/, hint: "use if #available(iOS X, *) and call the API directly" },
  { id: "dlopen/dlsym", pattern: /\b(?:dlopen|dlsym)\s*\(/, hint: "link the framework and call it directly" },
];

function parseArgs(argv) {
  const out = { dir: process.cwd() };
  for (let i = 2; i < argv.length; i++) {
    if (argv[i] === "--dir" && argv[i + 1]) {
      out.dir = path.resolve(argv[++i]);
    }
  }
  return out;
}

function walk(dir, out) {
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const e of entries) {
    if (e.isDirectory()) {
      if (SKIP_DIRS.has(e.name) || e.name.endsWith("Tests")) continue;
      walk(path.join(dir, e.name), out);
    } else if (e.isFile() && EXTS.has(path.extname(e.name))) {
      out.push(path.join(dir, e.name));
    }
  }
}

function isCommentLine(line) {
  const t = line.trim();
  return t.startsWith("//") || t.startsWith("*") || t.startsWith("/*");
}

function scanFile(file) {
  const lines = fs.readFileSync(file, "utf8").split(/\r?\n/);
  const hits = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (isCommentLine(line)) continue;
    if (ALLOW.test(line) || (i > 0 && ALLOW.test(lines[i - 1]))) continue;
    for (const rule of RULES) {
      if (rule.pattern.test(line)) {
        hits.push({ line: i + 1, rule, text: line.trim() });
      }
    }
  }
  return hits;
}

const args = parseArgs(process.argv);
const iosDir = path.join(args.dir, "ios");
const files = [];
walk(iosDir, files);
files.sort();

const violations = [];
for (const file of files) {
  for (const hit of scanFile(file)) {
    violations.push({ file: path.relative(args.dir, file), ...hit });
  }
}

if (violations.length) {
  console.error("[ios-dynamic-dispatch] FAIL: App Store Review Guideline 2.5.2 risk in iOS sources");
  for (const v of violations) {
    console.error(`- ${v.rule.id}: ${v.file}:${v.line}: ${v.text}`);
    console.error(`  fix: ${v.rule.hint}`);
  }
  console.error("See AGENTS.md section 'App Store Guideline 2.5.2 (iOS dynamic dispatch)'.");
  process.exit(1);
}

console.log(`[ios-dynamic-dispatch] OK (${files.length} iOS source file(s) scanned)`);

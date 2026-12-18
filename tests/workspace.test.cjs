// JS regression checks for the real workspace script with local request doubles.
const assert = require("node:assert/strict");
const test = require("node:test");
const { readFileSync } = require("node:fs");
const vm = require("node:vm");
const source = readFileSync("static/js/app.js", "utf8");

function workspace(view, status) {
  const calls = [];
  const listeners = {};
  const location = { href: "" };
  const body = {
    dataset: { console: view, role: "security_analyst" },
    addEventListener(name, handler) { listeners[name] = handler; },
  };
  const document = {
    body,
    querySelector(selector) {
      return selector.includes("vulnerability-filter") ? { value: status } : null;
    },
  };
  const window = { location, prompt: () => "reviewed" };
  const fetch = async (url, options) => {
    calls.push({url, options});
    return {ok: false, status: 400, headers: {get: () => "application/json"},
      json: async () => ({error: "Rejected"})};
  };
  vm.runInNewContext(source, {document, window, fetch, URLSearchParams});
  return {calls, listeners, location};
}

test("finding filter preserves limit and status", () => {
  for (const state of ["fixed", "open", ""]) {
    const {calls} = workspace("vulnerabilities", state);
    const query = new URL(calls[0].url, "http://fixture.invalid").searchParams;
    assert.equal(query.get("limit"), "200");
    assert.equal(query.get("status"), state || null);
  }
});

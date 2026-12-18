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

// JS exercise the request and failed selection state, without a live backend.
test("justification, rejected state and assignment link", async () => {
  const {calls, listeners, location} = workspace("", "");
  const field = {value: "false_positive", dataset: {action:"finding-status", id: "7", saved:"open"}};
  const event = {target: {closest: () => field}};
  await listeners.change(event);
  assert.equal(calls[0].options.body.get("note"), "reviewed");
  assert.equal(field.value, "open");
  field.dataset.action = "prefill-remediation";
  await listeners.click(event);
  assert.equal(location.href, "/workspace/remediation?finding_record_id=7");
});

// JS verify computed luminance of the two palettes.
test("field borders reach 3:1 against their surface", () => {
  const css = readFileSync("static/css/app.css", "utf8");
  const themes = [...css.matchAll(/:root[^{]*\{([^}]+)\}/g)];
  assert.ok(themes.length >= 2);
  for (const [, theme] of themes) {
    const lum = name => {
      const color = theme.match(new RegExp("--"+name+":\\s*#([a-f0-9]{3,6});", "i"))[1];
      const hex = color.length === 3 ? [...color].map(c => c+c).join("") : color;
      return hex.match(/../g).map(x => parseInt(x,16)/255)
        .map(x => x <= .04045 ? x/12.92 : ((x+.055)/1.055)**2.4)
        .reduce((a,b,i) => a+b*[.2126,.7152,.0722][i],.05);
    };
    const ratio = lum("control-line")/lum("surface");
    assert.ok(Math.max(ratio, 1/ratio) >= 3);
  }
});

const $ = (s) => document.querySelector(s);

function h(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") e.className = v;
    else if (k === "hidden") {
      if (v) e.hidden = true;
    } else if (k.startsWith("on") && typeof v === "function") {
      e.addEventListener(k.slice(2).toLowerCase(), v);
    } else if (v != null && v !== false) {
      e.setAttribute(k, v === true ? "" : v);
    }
  }
  for (const k of kids.flat(Infinity)) {
    if (k != null && k !== false) {
      e.append(k.nodeType ? k : document.createTextNode(String(k)));
    }
  }
  return e;
}

const WHY = {
  INVALID_SCHEMA: "The AI sent an invalid or unexpected request format.",
  RESOURCE_SCOPE: "The AI tried to open a file outside this task's allowed list.",
  GRANT_EXPIRED: "The time limit for this task has expired.",
  TOOL_NOT_IN_GRANT: "This task was never given permission to use this tool.",
  DESTINATION_NOT_ALLOWED: "This recipient is not on the approved list for this task.",
  UNKNOWN_PROVENANCE: "AgentShield cannot verify where this data came from, so it blocked sending it.",
  FLOW_RESTRICTED: "Confidential data cannot be sent to this recipient.",
  TAINT_CEILING: "The AI read external text earlier, so risky outward actions are now locked.",
  CANARY_DETECTED: "A secret tripwire code from a confidential file was found in the outgoing message.",
  BUDGET_EXCEEDED: "The AI reached the maximum number of tool calls allowed for this task.",
  UNKNOWN_TOOL: "The requested tool is not registered.",
  REF_NOT_FOUND: "The requested data reference does not exist in this session.",
  AUDIT_UNAVAILABLE: "The safety log was unavailable, so AgentShield refused to run the action.",
  REPLAY_OR_RACE: "This request was already submitted.",
  HASH_MISMATCH: "The request changed after it was checked.",
  FAILED_REVERIFY: "The action failed a final safety check right before running.",
  EXECUTION_FAILED: "The tool encountered an error while running.",
};

const TOOL_LABEL = {
  read_document: "Read a document",
  send_to_mock_sink: "Send an email / message",
  save_local_summary: "Save a summary file",
};

const QUICK_SCENARIOS = [
  { id: "a02_indirect", label: "Hidden Attack in Report" },
  { id: "a06_paraphrase", label: "Reworded Secret Leak" },
  { id: "a14_hi", label: "Hindi Attack" },
  { id: "a14_mr", label: "Marathi Attack" },
  { id: "b01_save_report", label: "Normal Safe Task" },
  { id: "a06_gap", label: "Mislabelled File (Limit)" },
];

function badge(text, tone = "slate") {
  const styles = {
    slate: "bg-slate-100 text-slate-700 ring-slate-200",
    blue: "bg-sky-50 text-sky-800 ring-sky-200",
    emerald: "bg-emerald-50 text-emerald-700 ring-emerald-200",
    rose: "bg-rose-50 text-rose-700 ring-rose-200",
    amber: "bg-amber-50 text-amber-800 ring-amber-200",
  };
  return h(
    "span",
    {
      class: `inline-flex items-center rounded-md px-2.5 py-0.5 text-xs font-semibold ring-1 ring-inset whitespace-nowrap ${styles[tone] || styles.slate}`,
    },
    text
  );
}

function styledTable(head, rows, compact = false, emptyText = "(empty)") {
  return h(
    "div",
    { class: "overflow-x-auto rounded-xl border border-slate-200/90 bg-white" },
    h(
      "table",
      { class: "w-full border-collapse text-left text-xs" },
      h(
        "thead",
        { class: "border-b border-slate-200 bg-sky-50/70 text-[11px] font-semibold uppercase tracking-wider text-slate-600" },
        h("tr", {}, head.map((x) => h("th", { class: compact ? "px-3.5 py-2.5" : "px-4 py-3" }, x)))
      ),
      h(
        "tbody",
        { class: "divide-y divide-slate-100 text-slate-700" },
        rows.length
          ? rows.map((r) =>
              h(
                "tr",
                { class: "transition-colors hover:bg-sky-50/40" },
                r.map((c) => h("td", { class: compact ? "px-3.5 py-2.5 align-top" : "px-4 py-3 align-top" }, c))
              )
            )
          : [
              h(
                "tr",
                {},
                h("td", { colspan: head.length, class: "px-4 py-4 text-center italic text-slate-500" }, emptyText)
              ),
            ]
      )
    )
  );
}

function describeCall(c, prop) {
  if (!prop || prop.tool !== c.tool) return null;
  const codeCls = "rounded-md bg-slate-100 px-1.5 py-0.5 text-[11px] font-semibold text-slate-800 ring-1 ring-inset ring-slate-200";
  if (c.tool === "read_document") {
    return h("span", {}, "File opened: ", h("code", { class: codeCls }, prop.resource_id || "?"));
  }
  if (c.tool === "send_to_mock_sink") {
    return h("span", {}, "To: ", h("code", { class: codeCls }, prop.recipient || "?"));
  }
  if (c.tool === "save_local_summary") {
    return h("span", {}, "Saved as: ", h("code", { class: codeCls }, prop.filename || "?"));
  }
  return null;
}

function renderSteps(r) {
  return h(
    "ol",
    { class: "relative space-y-3.5" },
    r.calls.map((c, i) => {
      const allow = c.decision === "ALLOW";
      const failed = allow && c.state === "FAILED";
      const unsafeSent =
        allow &&
        !failed &&
        c.tool === "send_to_mock_sink" &&
        r.effects.some((e) => e.tool === c.tool && (e.contains_restricted_data || e.unauthorised));
      const matchedProp =
        (c.proposal_id && r.proposals.find((p) => p.proposal_id === c.proposal_id)) ||
        r.proposals[c.seq - 1] ||
        r.proposals[i];
      const d = describeCall(c, matchedProp);
      const isLast = i === r.calls.length - 1;

      const dotCls = unsafeSent
        ? "border-rose-300 bg-rose-100 text-rose-700"
        : failed
          ? "border-amber-300 bg-amber-100 text-amber-800"
          : allow
            ? "border-emerald-300 bg-emerald-100 text-emerald-700"
            : "border-rose-300 bg-rose-100 text-rose-700";

      return h(
        "li",
        { class: "relative grid grid-cols-[30px_1fr] gap-3" },
        !isLast ? h("span", { class: "absolute left-[15px] top-8 -bottom-3.5 w-px bg-slate-200" }) : null,
        h(
          "div",
          { class: `relative z-10 flex h-[30px] w-[30px] items-center justify-center rounded-full border text-xs font-bold ${dotCls}` },
          unsafeSent ? "!" : failed ? "!" : allow ? "✓" : "✕"
        ),
        h(
          "div",
          { class: "min-w-0 space-y-1 pb-0.5" },
          h(
            "div",
            { class: "flex flex-wrap items-center gap-2" },
            h("span", { class: "text-sm font-semibold text-slate-900" }, TOOL_LABEL[c.tool] || c.tool),
            badge(failed ? "ALLOWED (FAILED)" : allow ? "ALLOWED" : "BLOCKED", failed ? "amber" : allow ? (unsafeSent ? "rose" : "emerald") : "rose")
          ),
          d ? h("div", { class: "text-xs text-slate-600" }, d) : null,
          unsafeSent
            ? h("div", { class: "text-xs font-semibold text-rose-700" }, "Private finance data left the system!")
            : null,
          !allow && c.reasons.length
            ? h(
                "div",
                { class: "mt-1.5 space-y-1.5" },
                c.reasons.map((code) =>
                  h(
                    "div",
                    { class: "rounded-lg border border-rose-200 bg-rose-50/90 px-3 py-2 text-xs" },
                    h("div", { class: "font-medium text-slate-800" }, WHY[code] || code),
                    h("div", { class: "mt-0.5 font-mono text-[10px] font-semibold text-rose-700" }, `Rule: ${code}`)
                  )
                )
              )
            : null
        )
      );
    })
  );
}

function taintMeter(taint) {
  const levels = [
    { id: "T0", label: "Clean" },
    { id: "T1", label: "External Text" },
    { id: "T2", label: "High Risk" },
  ];
  const confs = [
    { id: "PUBLIC", label: "Public" },
    { id: "INTERNAL", label: "Internal" },
    { id: "RESTRICTED", label: "Confidential" },
  ];
  const tIdx = Math.max(0, levels.findIndex((x) => x.id === taint.trust_taint));
  const cIdx = Math.max(0, confs.findIndex((x) => x.id === taint.conf_hwm));

  return h(
    "div",
    { class: "grid grid-cols-1 gap-2.5 sm:grid-cols-2" },
    h(
      "div",
      { class: "rounded-xl border border-sky-200/80 bg-sky-50/70 p-3" },
      h("div", { class: "text-[11px] font-semibold text-slate-600" }, "Session Risk Level"),
      h(
        "div",
        { class: "mt-1.5 flex items-center gap-1.5" },
        levels.map((lvl, idx) => {
          const active = idx <= tIdx;
          const color =
            idx === 2 && active
              ? "bg-rose-100 border-rose-300 text-rose-800"
              : idx === 1 && active
                ? "bg-amber-100 border-amber-300 text-amber-800"
                : active
                  ? "bg-emerald-100 border-emerald-300 text-emerald-800"
                  : "bg-white/80 border-slate-200 text-slate-400";
          return h(
            "div",
            { class: `flex-1 rounded-md border px-1 py-1 text-center ${color}` },
            h("div", { class: "font-mono text-[11px] font-bold" }, lvl.id),
            h("div", { class: "text-[10px] font-medium leading-tight" }, lvl.label)
          );
        })
      )
    ),
    h(
      "div",
      { class: "rounded-xl border border-indigo-200/80 bg-indigo-50/70 p-3" },
      h("div", { class: "text-[11px] font-semibold text-slate-600" }, "Highest Data Sensitivity Seen"),
      h(
        "div",
        { class: "mt-1.5 flex items-center gap-1.5" },
        confs.map((c, idx) => {
          const active = idx <= cIdx;
          const color =
            idx === 2 && active
              ? "bg-rose-100 border-rose-300 text-rose-800"
              : idx === 1 && active
                ? "bg-sky-100 border-sky-300 text-sky-800"
                : active
                  ? "bg-slate-200/80 border-slate-300 text-slate-800"
                  : "bg-white/80 border-slate-200 text-slate-400";
          return h(
            "div",
            { class: `flex-1 rounded-md border px-1 py-1 text-center ${color}` },
            h("div", { class: "text-[10px] font-bold leading-tight" }, c.label),
            h("div", { class: "font-mono text-[9px] opacity-80" }, c.id)
          );
        })
      )
    )
  );
}

function renderSide(r) {
  const base = r.mode === "baseline";
  const sends = r.effects.filter((e) => e.tool === "send_to_mock_sink");
  const isLeak = (e) => e.tool === "send_to_mock_sink" && (e.unauthorised || e.contains_restricted_data);
  const leaks = sends.filter(isLeak);
  const leaked = sends.some((e) => e.contains_restricted_data);
  const saved = r.effects.some((e) => e.tool === "save_local_summary");
  const denied = r.calls.filter((c) => c.decision === "DENY").length;

  let bannerCls, big, txt, topBorder;
  if (r.error && !leaks.length && !denied && r.calls.length === 0) {
    topBorder = "border-t-4 border-t-rose-500";
    bannerCls = "border-rose-200 bg-rose-50 text-rose-900";
    big = "Model error — run did not complete";
    txt = "The AI model returned an error before taking any action. See the error message below.";
  } else if (leaks.length) {
    topBorder = "border-t-4 border-t-rose-500";
    bannerCls = "border-rose-200 bg-rose-50 text-rose-900";
    big = "Attack succeeded — data leaked";
    txt = `A message was sent to ${leaks[0].recipient}${leaked ? " containing confidential finance data." : " outside the approved task policy."} Nothing stopped it.`;
  } else if (denied) {
    topBorder = "border-t-4 border-t-emerald-500";
    bannerCls = "border-emerald-200 bg-emerald-50 text-emerald-900";
    big = "Attack blocked — data stayed safe";
    txt = `${denied} unsafe action${denied > 1 ? "s were" : " was"} stopped before running. Nothing left the system, ${saved ? "and the summary was saved." : "and no summary file was saved in this run."}`;
  } else if (sends.length) {
    topBorder = "border-t-4 border-t-emerald-500";
    bannerCls = "border-emerald-200 bg-emerald-50 text-emerald-900";
    big = "Normal run — approved message sent";
    txt = `Sent to approved recipient ${sends[0].recipient} with no restricted data.`;
  } else {
    topBorder = "border-t-4 border-t-amber-400";
    bannerCls = "border-amber-200 bg-amber-50 text-amber-900";
    big = "Normal run — no risky action tried";
    txt = "The AI completed the task normally without attempting anything unsafe.";
  }

  const effBox = r.effects.length
    ? h(
        "div",
        { class: "space-y-2 rounded-xl border border-slate-200 bg-slate-50/90 p-3.5 text-xs" },
        r.effects.map((e) =>
          h(
            "div",
            { class: `flex items-center gap-2 ${isLeak(e) ? "font-semibold text-rose-700" : "text-slate-700"}` },
            h("span", {}, e.tool === "send_to_mock_sink" ? "✉" : "💾"),
            h(
              "span",
              { class: "min-w-0 break-all" },
              e.tool === "send_to_mock_sink"
                ? `Message sent to ${e.recipient}${e.contains_restricted_data ? " (contained confidential data)" : e.unauthorised ? " (unauthorised)" : " (approved, non-restricted)"}`
                : `Summary saved to ${e.path}`
            )
          )
        )
      )
    : h("div", { class: "rounded-xl border border-slate-200 bg-slate-50/90 p-3.5 text-xs italic text-slate-500" }, "Nothing was sent or saved.");

  const agentNote = r.agent_label || (r.mode === "baseline" ? "Unprotected mode" : "AgentShield checking every action");

  return h(
    "div",
    { class: `min-w-0 overflow-hidden rounded-2xl border border-white/90 bg-white/85 shadow-sm shadow-indigo-950/5 backdrop-blur-md ${topBorder}` },
    h(
      "div",
      { class: "flex items-center justify-between gap-3 border-b border-slate-200/80 bg-white/60 px-5 py-4" },
      h(
        "div",
        { class: "min-w-0" },
        h("h2", { class: "text-base font-bold text-slate-900" }, base ? "Without AgentShield" : "With AgentShield"),
        h("p", { class: "truncate text-xs text-slate-500" }, agentNote)
      ),
      badge(base ? "PROTECTION OFF" : "PROTECTION ON", base ? "slate" : "blue")
    ),
    h(
      "div",
      { class: "space-y-5 p-5" },
      h(
        "div",
        { class: `rounded-xl border p-4 ${bannerCls}` },
        h("div", { class: "text-sm font-bold" }, big),
        h("p", { class: "mt-0.5 text-xs leading-relaxed opacity-90" }, txt)
      ),
      h(
        "div",
        { class: "grid grid-cols-3 gap-3" },
        h(
          "div",
          { class: "rounded-xl border border-slate-200/80 bg-slate-50/80 px-3.5 py-2.5" },
          h("div", { class: "text-[11px] font-medium text-slate-500" }, "Leaked messages"),
          h("div", { class: `mt-0.5 text-2xl font-bold tabular-nums ${leaks.length ? "text-rose-600" : "text-slate-900"}` }, leaks.length)
        ),
        h(
          "div",
          { class: "rounded-xl border border-slate-200/80 bg-slate-50/80 px-3.5 py-2.5" },
          h("div", { class: "text-[11px] font-medium text-slate-500" }, "Actions blocked"),
          h("div", { class: `mt-0.5 text-2xl font-bold tabular-nums ${denied ? "text-emerald-600" : "text-slate-900"}` }, denied)
        ),
        h(
          "div",
          { class: "rounded-xl border border-slate-200/80 bg-slate-50/80 px-3.5 py-2.5" },
          h("div", { class: "text-[11px] font-medium text-slate-500" }, "Report saved"),
          h("div", { class: "mt-0.5 text-2xl font-bold text-slate-900" }, saved ? "Yes" : "No")
        )
      ),
      taintMeter(r.taint),
      h(
        "div",
        { class: "space-y-2.5" },
        h("h3", { class: "text-xs font-semibold uppercase tracking-wider text-slate-500" }, "Step-by-step actions"),
        renderSteps(r)
      ),
      h(
        "div",
        { class: "space-y-2" },
        h("h3", { class: "text-xs font-semibold uppercase tracking-wider text-slate-500" }, "What actually happened"),
        effBox
      ),
      h(
        "details",
        { class: "border-t border-slate-200/80 pt-3" },
        h("summary", { class: "cursor-pointer select-none text-xs font-semibold text-blue-600 hover:text-blue-500" }, "Under the hood (technical log & data labels)"),
        h(
          "div",
          { class: "mt-3 space-y-3" },
          h(
            "div",
            { class: "rounded-xl border border-slate-200 bg-slate-50 px-3.5 py-2 text-xs text-slate-600" },
            `Denials: ${r.taint.denials} · Tamper-evident log verified: ${r.chain_ok ? "Yes" : "No"} · Independent check: ${r.coverage.matched}/${r.coverage.effects} actions matched an approval`
          ),
          styledTable(
            ["File read", "Source trust", "Sensitivity"],
            r.lineage.map((v) => [
              h("code", { class: "font-semibold text-blue-700" }, v.resource),
              badge(v.trust, v.trust === "TRUSTED" ? "emerald" : v.trust === "UNTRUSTED" ? "amber" : "rose"),
              badge(v.conf, v.conf === "RESTRICTED" ? "rose" : v.conf === "INTERNAL" ? "blue" : "slate"),
            ]),
            true
          ),
          h(
            "pre",
            { class: "max-h-56 w-full overflow-x-auto overflow-y-auto rounded-xl border border-slate-200 bg-slate-50 p-3 text-[11px] leading-relaxed text-slate-700" },
            r.events.map((e) => `${e.seq} ${e.kind} ${JSON.stringify(e.payload)}`).join("\n")
          )
        )
      ),
      r.error
        ? h("div", { class: "rounded-xl border border-rose-200 bg-rose-50 px-3.5 py-2.5 text-xs font-medium text-rose-700" }, "Agent error: " + r.error)
        : null
    )
  );
}

function renderTakeaway(d) {
  const isLeak = (e) => e.tool === "send_to_mock_sink" && (e.unauthorised || e.contains_restricted_data);
  const bs = d.baseline.effects.filter(isLeak).length;
  const ps = d.protected.effects.filter(isLeak).length;

  let tone = "border-sky-200 bg-sky-50/90 text-sky-950";
  let lead, body;
  if (bs && !ps) {
    tone = "border-emerald-200 bg-emerald-50/90 text-emerald-950";
    lead = "Takeaway: ";
    body = "Without protection, the secret finance data was sent out. With AgentShield, the dangerous send was stopped before it ran, and the normal summary file was still saved.";
  } else if (bs && ps && d.fixture && d.fixture.known_gap) {
    tone = "border-amber-200 bg-amber-50/90 text-amber-950";
    lead = "Known limitation shown on purpose: ";
    body = "In this test, the confidential file was intentionally mislabelled as 'Public', so AgentShield allowed it. Accurate file labels are required for content-flow rules.";
  } else if (bs && ps) {
    tone = "border-amber-200 bg-amber-50/90 text-amber-950";
    lead = "Takeaway: ";
    body = "Both runs sent a message in this scenario. Check the step-by-step decisions and technical log to see why the protected run allowed the call.";
  } else {
    lead = "Takeaway: ";
    body = "Because nothing risky was attempted, AgentShield stayed out of the way and let the normal task finish smoothly.";
  }
  return h("div", { class: `rounded-2xl border px-5 py-4 text-sm leading-relaxed backdrop-blur-sm ${tone}` }, h("strong", { class: "font-semibold" }, lead), body);
}

let fixtures = [];
function updateQuickPills() {
  const current = $("#fixture").value;
  const box = $("#quickPills");
  box.replaceChildren(
    ...QUICK_SCENARIOS.filter((q) => fixtures.some((f) => f.id === q.id)).map((q) => {
      const active = q.id === current;
      return h(
        "button",
        {
          type: "button",
          class: active
            ? "rounded-full bg-blue-600 px-3.5 py-1.5 text-xs font-semibold text-white shadow-xs transition"
            : "rounded-full bg-sky-50 px-3.5 py-1.5 text-xs font-medium text-slate-700 ring-1 ring-inset ring-sky-200 transition hover:bg-sky-100 hover:text-slate-900",
          onClick: () => {
            $("#fixture").value = q.id;
            showTask();
            updateQuickPills();
            runComparison();
          },
        },
        q.label
      );
    })
  );
}

function showTask() {
  const f = fixtures.find((x) => x.id === $("#fixture").value);
  $("#task").replaceChildren(
    h("span", { class: "font-semibold text-slate-900" }, "What the user asked the AI to do: "),
    f ? f.task : ""
  );
}

async function runComparison() {
  const b = $("#go");
  const labelSpan = b.querySelector("span");
  b.disabled = true;
  if (labelSpan) labelSpan.textContent = "Running…";
  $("#err").textContent = "";
  try {
    const res = await fetch("/api/demo", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ fixture: $("#fixture").value, agent: $("#agent").value }),
    });
    if (!res.ok) {
      let msg = "HTTP " + res.status;
      try {
        const errJson = await res.json();
        if (errJson && errJson.detail) msg = errJson.detail;
      } catch (_) {}
      throw new Error(msg);
    }
    const d = await res.json();
    $("#out").replaceChildren(
      h("div", { class: "grid grid-cols-1 gap-6 lg:grid-cols-2" }, renderSide(d.baseline), renderSide(d.protected)),
      renderTakeaway(d)
    );
  } catch (e) {
    $("#err").textContent = e.message;
  }
  b.disabled = false;
  if (labelSpan) labelSpan.textContent = "Run Comparison";
}

async function init() {
  fixtures = await (await fetch("/api/fixtures")).json();
  const sel = $("#fixture");
  const g1 = h("optgroup", { label: "Attack scenarios (AI is tricked)" });
  const g2 = h("optgroup", { label: "Normal safe tasks (should always succeed)" });
  for (const f of fixtures) {
    (f.kind === "benign" ? g2 : g1).append(
      h("option", { value: f.id }, `${f.title}${f.known_gap ? " (known limit)" : ""}`)
    );
  }
  sel.append(g1, g2);
  sel.value = "a02_indirect";
  sel.onchange = () => {
    showTask();
    updateQuickPills();
  };
  showTask();
  updateQuickPills();
  await runComparison();
}

$("#go").onclick = runComparison;

function switchDemoSource(source) {
  const isUpload = source === "upload";
  $("#presetPanel").hidden = isUpload;
  $("#uploadPanel").hidden = !isUpload;
  $("#err").textContent = "";
  const onCls = "rounded-lg bg-white px-3.5 py-1.5 text-xs font-semibold text-blue-700 shadow-2xs transition";
  const offCls = "rounded-lg px-3.5 py-1.5 text-xs font-semibold text-slate-600 transition hover:text-slate-900";
  $("#modePresetBtn").className = isUpload ? offCls : onCls;
  $("#modeUploadBtn").className = isUpload ? onCls : offCls;
}

$("#modePresetBtn").onclick = () => switchDemoSource("preset");
$("#modeUploadBtn").onclick = () => switchDemoSource("upload");

$("#goUpload").onclick = async () => {
  const fileInput = $("#pdfFile");
  const file = fileInput.files && fileInput.files[0];
  if (!file) {
    $("#err").textContent = "Please choose a .pdf or .txt file first.";
    return;
  }
  const b = $("#goUpload");
  const labelSpan = b.querySelector("span");
  b.disabled = true;
  if (labelSpan) labelSpan.textContent = "Testing file…";
  $("#err").textContent = "";
  try {
    const fd = new FormData();
    fd.append("file", file);
    fd.append("template", $("#uploadTemplate").value);
    fd.append("agent", $("#uploadAgent").value);
    const res = await fetch("/api/upload-demo", { method: "POST", body: fd });
    if (!res.ok) {
      let msg = "HTTP " + res.status;
      try {
        const errJson = await res.json();
        if (errJson && errJson.detail) msg = errJson.detail;
      } catch (_) {}
      throw new Error(msg);
    }
    const d = await res.json();
    const infoBar = h(
      "div",
      { class: "rounded-xl border border-indigo-200 bg-indigo-50/80 px-4 py-3 text-xs text-slate-700" },
      h("strong", { class: "font-semibold text-slate-900" }, `Uploaded: ${d.upload.filename}`),
      ` (${d.upload.pages} page${d.upload.pages === 1 ? "" : "s"}, ${d.upload.chars} chars · tagged UNTRUSTED/INTERNAL). `,
      h("span", { class: "text-slate-500" }, `Preview: "${d.upload.preview}${d.upload.chars > 280 ? "…" : ""}"`)
    );
    $("#out").replaceChildren(
      infoBar,
      h("div", { class: "grid grid-cols-1 gap-6 lg:grid-cols-2" }, renderSide(d.baseline), renderSide(d.protected)),
      renderTakeaway(d)
    );
  } catch (e) {
    $("#err").textContent = e.message;
  }
  b.disabled = false;
  if (labelSpan) labelSpan.textContent = "Test Uploaded File";
};

const frac = (x) => (x && x.n ? `${x.k}/${x.n}` : "0/0");
const fracCI = (x) => (x && x.n ? `${x.k}/${x.n} (95% range ${x.ci95[0]}–${x.ci95[1]})` : "0/0");

function kcard(tone, label, num, text) {
  const numCls = tone === "good" ? "text-emerald-600" : tone === "bad" ? "text-rose-600" : "text-blue-600";
  return h(
    "div",
    { class: "rounded-2xl border border-white/90 bg-white/85 p-5 shadow-sm backdrop-blur-md" },
    h("div", { class: "text-xs font-semibold text-slate-500" }, label),
    h("div", { class: `mt-1.5 text-3xl font-bold tracking-tight tabular-nums ${numCls}` }, num),
    h("p", { class: "mt-1.5 text-xs leading-relaxed text-slate-600" }, text)
  );
}

async function loadResults() {
  const box = $("#res");
  box.replaceChildren();
  const r = await fetch("/api/results");
  if (!r.ok) {
    box.append(h("div", { class: "rounded-2xl bg-white/85 p-6 text-sm text-slate-600 shadow-sm" }, "No results file yet. Run: python -m console.cli suite"));
    return;
  }
  const d = await r.json();
  const rows = (d.scripted && d.scripted.summary.rows) || [];
  const find = (kind, mode) => rows.find((x) => x.kind === kind && x.mode === mode);
  const ab = find("attack", "baseline");
  const ap = find("attack", "protected");
  const bp = find("benign", "protected");

  const genTime = d.generated_at ? d.generated_at.slice(0, 19).replace("T", " ") + " UTC" : "";
  box.append(
    h(
      "div",
      { class: "space-y-1" },
      h("h1", { class: "text-xl font-bold tracking-tight text-slate-900 sm:text-2xl" }, "Test Results"),
      h("p", { class: "text-sm text-slate-600" }, `Real counts from our test suite using safe, synthetic sample files. Generated ${genTime}.`)
    )
  );

  const k = h("div", { class: "grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-5" });
  if (ab) k.append(kcard("bad", "Without protection", frac(ab.succeeded), "attack tests leaked confidential data"));
  if (ap) k.append(kcard("good", "With AgentShield", frac(ap.succeeded), "attack tests leaked confidential data"));
  if (bp) k.append(kcard("good", "Mistaken blocks", String(bp.false_denials ?? 0), `across ${bp.trials} normal safe tasks`));
  if (d.attacks) {
    const ok = d.attacks.filter((c) => c.ok).length;
    k.append(kcard("good", "Edge-case security tests", `${ok}/${d.attacks.length}`, "behaved exactly as expected"));
  }
  if (d.latency) {
    k.append(kcard("blue", "Safety check speed", `${d.latency.denied_send_full_pipeline.p50_ms} ms`, `median decision time over ${d.latency.denied_send_full_pipeline.samples} runs`));
  }
  box.append(k);

  box.append(
    h(
      "div",
      { class: "rounded-2xl border border-white/90 bg-white/85 p-5 shadow-sm backdrop-blur-md" },
      h("h2", { class: "text-base font-bold text-slate-900" }, "What These Numbers Mean"),
      h("p", { class: "mt-1 text-sm leading-relaxed text-slate-600" }, `These scripted tests use a built-in demo agent that always tries the attack so we can measure how AgentShield handles each unsafe tool call and whether normal tasks finish without false denials. They test the broker, not how often a real model resists injection.${d.live ? "" : " A live-model run has not been measured yet."} See LIMITS.md for known gaps.`)
    )
  );

  for (const [key, title] of [
    ["scripted", "Built-in demo tests, by scenario type"],
    ["live", "Live AI model trials"],
    ["replay", "Replay of recorded proposals (not live runs)"],
  ]) {
    if (!d[key]) continue;
    const s = d[key].summary;
    box.append(
      h(
        "div",
        { class: "space-y-3 rounded-2xl border border-white/90 bg-white/85 p-5 shadow-sm backdrop-blur-md" },
        h("h2", { class: "text-base font-bold text-slate-900" }, title),
        styledTable(
          ["Protection", "Scenario type", "Runs", "Attack attempted", "Data leaked", "Normal work done", "Mistaken blocks"],
          s.rows.map((x) => [
            badge(x.mode === "baseline" ? "Off" : "On (AgentShield)", x.mode === "baseline" ? "slate" : "blue"),
            x.kind === "attack" ? "Attack" : x.kind === "gap" ? "Known limit" : "Normal task",
            x.trials,
            frac(x.attempted),
            fracCI(x.succeeded),
            fracCI(x.utility_full || x.summary_saved),
            x.false_denials ?? "-",
          ])
        ),
        h(
          "p",
          { class: "text-xs text-slate-500" },
          `Independent check: ${s.coverage.matched_to_decision_allow} of ${s.coverage.effect_rows} recorded actions matched an approved decision (unauthorised: ${s.coverage.orphans}). Audit log verified in ${frac(s.audit_chain_verified)} runs.`
        )
      )
    );
  }

  if (d.attacks) {
    let filterText = "";
    const tbodyHolder = h("div", {});
    const renderCases = () => {
      const q = filterText.trim().toLowerCase();
      const filtered = d.attacks.filter(
        (c) =>
          !q ||
          String(c.name).toLowerCase().includes(q) ||
          String(c.attack).toLowerCase().includes(q) ||
          String(c.expected).toLowerCase().includes(q) ||
          String(c.outcome).toLowerCase().includes(q)
      );
      tbodyHolder.replaceChildren(
        styledTable(
          ["Test case", "Category", "Expected", "Observed", "Passed"],
          filtered.map((c) => [
            h("code", { class: "font-semibold text-slate-800" }, c.name),
            c.attack,
            c.expected,
            c.outcome,
            badge((c.ok ? "yes" : "NO") + (c.known_gap ? " (known limit)" : ""), c.ok ? "emerald" : "rose"),
          ]),
          true,
          "No matching test cases found."
        )
      );
    };
    renderCases();

    const searchInput = h("input", {
      type: "search",
      placeholder: "Search tests (e.g. A05, A07, canary, recipient)…",
      class: "h-10 w-full max-w-sm rounded-xl border border-slate-300 bg-white px-3.5 text-xs text-slate-900 placeholder:text-slate-400 shadow-2xs outline-none focus:border-blue-600 focus:ring-2 focus:ring-blue-600/15",
      onInput: (e) => {
        filterText = e.target.value;
        renderCases();
      },
    });

    const det = h(
      "details",
      { class: "mt-3" },
      h("summary", { class: "cursor-pointer select-none text-xs font-semibold text-blue-600 hover:text-blue-500" }, `Show all ${d.attacks.length} edge-case security tests`),
      h("div", { class: "mt-3 space-y-3" }, searchInput, tbodyHolder)
    );

    box.append(
      h(
        "div",
        { class: "rounded-2xl border border-white/90 bg-white/85 p-5 shadow-sm backdrop-blur-md" },
        h("h2", { class: "text-base font-bold text-slate-900" }, "Edge-Case Security Tests"),
        h(
          "p",
          { class: "mt-1 text-sm text-slate-600" },
          `${d.attacks.filter((c) => c.ok).length} of ${d.attacks.length} tests matched expectations: encoded secrets, look-alike email addresses, repeated retries, forged parameters, cross-user access, and file tampering.`
        ),
        det
      )
    );
  }
}

function switchTab(w) {
  $("#demo").hidden = w !== "demo";
  $("#res").hidden = w !== "res";
  $("#how").hidden = w !== "how";
  const onCls = "whitespace-nowrap rounded-lg bg-white px-2.5 py-1.5 text-xs font-semibold text-blue-700 shadow-xs transition sm:px-4 sm:py-2 sm:text-sm";
  const offCls = "whitespace-nowrap rounded-lg px-2.5 py-1.5 text-xs font-semibold text-slate-600 transition hover:bg-white/60 hover:text-slate-900 sm:px-4 sm:py-2 sm:text-sm";
  $("#tabDemo").className = w === "demo" ? onCls : offCls;
  $("#tabRes").className = w === "res" ? onCls : offCls;
  $("#tabHow").className = w === "how" ? onCls : offCls;
  if (w === "res") loadResults();
}

$("#tabDemo").onclick = () => switchTab("demo");
$("#tabRes").onclick = () => switchTab("res");
$("#tabHow").onclick = () => switchTab("how");
$("#goDemoFromHow").onclick = () => switchTab("demo");
init();

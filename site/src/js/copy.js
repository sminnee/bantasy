// Adds a Copy button to each code block outside the trap demo. The
// clipboard gets the block's text without the "$ " prompts. A rule block
// is wrapped for the page, and a rule file takes one rule per line, so
// its lines are joined.
// The result also goes to the #copy-status live region, for a screen reader.
const status = document.getElementById("copy-status");
const announce = (text) => { if (status) status.textContent = text; };

if (navigator.clipboard) {
  for (const pre of document.querySelectorAll("pre.code")) {
    if (pre.closest(".trap-demo")) continue;
    const button = document.createElement("button");
    button.type = "button";
    button.className = "code-btn";
    button.textContent = "Copy";
    button.addEventListener("click", async () => {
      const code = pre.querySelector("code").cloneNode(true);
      for (const prompt of code.querySelectorAll(".p")) prompt.remove();
      try {
        let text = code.textContent;
        if (pre.classList.contains("rule")) text = text.replace(/\n\s*/g, "");
        await navigator.clipboard.writeText(text);
        button.textContent = "Copied";
        announce("Copied");
      } catch {
        button.textContent = "Copy failed";
        announce("Copy failed");
      }
      setTimeout(() => {
        button.textContent = "Copy";
        announce("");
      }, 2000);
    });
    // The button sits in a wrapper, so it stays put when the block scrolls.
    const wrap = document.createElement("div");
    wrap.className = "code-wrap";
    pre.before(wrap);
    wrap.append(pre, button);
  }
}

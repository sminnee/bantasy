// Plays the trap demo: step 1, then steps 1–2, then 1–3, a hold, and again.
// Hidden steps use opacity, so a screen reader reads all three, and the box
// keeps its height. With reduced motion, or no script, all three show.
const demo = document.querySelector(".trap-demo");
const motion = matchMedia("(prefers-reduced-motion: reduce)");

if (demo && !motion.matches) {
  const delays = { 1: 1500, 2: 1500, 3: 4000 };
  let timer;

  // The label says what the button does. It has no aria-pressed: a button
  // that changes its label and its state at once reads as two changes.
  const button = document.createElement("button");
  button.type = "button";
  button.className = "code-btn demo-toggle";

  const show = (n) => {
    demo.dataset.step = String(n);
    timer = setTimeout(() => show(n === 3 ? 1 : n + 1), delays[n]);
  };
  const play = () => {
    demo.classList.add("playing");
    button.textContent = "Pause";
    show(1);
  };
  const pause = () => {
    clearTimeout(timer);
    demo.classList.remove("playing");
    button.textContent = "Play";
  };

  button.addEventListener("click", () => {
    if (demo.classList.contains("playing")) pause();
    else play();
  });
  demo.querySelector(".caption").append(button);

  motion.addEventListener("change", () => {
    if (!motion.matches) return;
    pause();
    button.remove();
  });

  play();
}

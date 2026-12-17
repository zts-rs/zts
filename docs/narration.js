(() => {
  const scene = document.querySelector('.scene');
  const speech = scene.querySelector('.dialogue p');
  const advance = scene.querySelector('.advance');
  const playback = scene.querySelector('.playback');
  const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)');
  const lines = [
    speech.textContent,
    'Tried to phone home. zts put me in airplane mode.',
    'Tried to sneak into startup. Now I’m a popsicle.'
  ];
  let index = 0;
  let timer;
  let paused = reducedMotion.matches;
  let visible = false;

  function schedule() {
    clearTimeout(timer);
    if (!paused && visible && !document.hidden) timer = setTimeout(next, 4500);
  }

  function next() {
    index = (index + 1) % lines.length;
    scene.dataset.scene = index;
    speech.textContent = lines[index];
    const last = index === lines.length - 1;
    advance.textContent = last ? 'Replay' : 'Next';
    advance.setAttribute('aria-label', last ? 'Replay sandbox demo' : 'Next scene');
    schedule();
  }

  function setPaused(value) {
    paused = value;
    scene.classList.toggle('paused', paused);
    speech.setAttribute('aria-live', paused ? 'polite' : 'off');
    playback.title = paused ? 'Play dialogue' : 'Pause dialogue';
    playback.setAttribute('aria-label', playback.title);
    schedule();
  }

  advance.hidden = playback.hidden = false;
  advance.addEventListener('click', next);
  playback.addEventListener('click', () => setPaused(!paused));
  reducedMotion.addEventListener('change', event => {
    if (event.matches) setPaused(true);
  });
  document.addEventListener('visibilitychange', schedule);
  setPaused(paused);
  new IntersectionObserver(([entry]) => {
    visible = entry.intersectionRatio >= 0.5;
    schedule();
  }, {threshold: 0.5}).observe(scene.querySelector('.dialogue'));
})();

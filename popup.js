(function () {
  'use strict';

  const TOGGLE_KEY = 'plgEnabled';

  function setToggleUI(value) {
    const toggle = document.getElementById('toggle');
    if (!toggle) return;
    toggle.checked = !!value;
  }

  function readEnabled() {
    return new Promise((resolve) => {
      try {
        chrome.storage.local.get([TOGGLE_KEY], (res) => {
          resolve(res && typeof res[TOGGLE_KEY] === 'boolean' ? res[TOGGLE_KEY] : true);
        });
      } catch {
        resolve(true);
      }
    });
  }

  function writeEnabled(v) {
    return new Promise((resolve) => {
      try {
        chrome.storage.local.set({ [TOGGLE_KEY]: !!v }, () => resolve());
      } catch {
        resolve();
      }
    });
  }

  async function init() {
    const toggle = document.getElementById('toggle');
    const saveBtn = document.getElementById('saveBtn');
    if (!toggle || !saveBtn) return;

    const enabled = await readEnabled();
    setToggleUI(enabled);

    saveBtn.addEventListener('click', async () => {
      await writeEnabled(toggle.checked);
      // Close popup.
      try {
        window.close();
      } catch {
        // ignore
      }
    });
  }

  init();
})();


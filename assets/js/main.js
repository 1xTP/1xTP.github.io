document.addEventListener('DOMContentLoaded', () => {
  const menuToggle = document.querySelector('.menu-toggle');
  const sidebar = document.querySelector('.sidebar');

  if (menuToggle && sidebar) {
    const setOpen = (isOpen) => {
      sidebar.classList.toggle('is-open', isOpen);
      menuToggle.setAttribute('aria-expanded', String(isOpen));
    };

    menuToggle.addEventListener('click', () => {
      setOpen(!sidebar.classList.contains('is-open'));
    });

    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && sidebar.classList.contains('is-open')) {
        setOpen(false);
        menuToggle.focus();
      }
    });
  }

  const bindFilter = (inputId, cardSelector, displayMode) => {
    const input = document.getElementById(inputId);
    if (!input) return;

    const cards = Array.from(document.querySelectorAll(cardSelector));
    const status = document.getElementById('searchStatus');
    const emptyMsg = document.getElementById('searchEmpty');

    input.addEventListener('input', (e) => {
      const term = e.target.value.trim().toLowerCase();
      let visible = 0;

      cards.forEach((card) => {
        const match = card.innerText.toLowerCase().includes(term);
        card.style.display = match ? displayMode : 'none';
        if (match) visible += 1;
      });

      if (emptyMsg) {
        emptyMsg.style.display = visible === 0 ? 'block' : 'none';
      }
      if (status) {
        status.textContent = term
          ? `${visible} matching ${visible === 1 ? 'result' : 'results'}`
          : '';
      }
    });
  };

  bindFilter('ctfSearch', '.ctf-card', 'flex');
  bindFilter('categorySearch', '.searchable-card', 'block');
});

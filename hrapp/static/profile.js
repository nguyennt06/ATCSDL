document.addEventListener('DOMContentLoaded', () => {
  const form = document.getElementById('profile-form');
  const feedback = document.getElementById('profile-feedback');
  if (!form || !feedback) return;

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const submitButton = form.querySelector('button[type="submit"]');
    const payload = Object.fromEntries(new FormData(form).entries());
    const csrfToken = payload.csrf_token || '';
    submitButton.disabled = true;
    feedback.hidden = true;

    try {
      const response = await fetch(form.action, {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          'Accept': 'application/json',
          'Content-Type': 'application/json',
          'X-CSRF-Token': csrfToken
        },
        body: JSON.stringify(payload)
      });
      let result = {};
      try {
        result = await response.json();
      } catch {
        // Keep the UI message generic if the server returns an HTML error page.
      }
      if (response.ok && result.next_url) {
        window.location.assign(result.next_url);
        return;
      }
      feedback.className = response.ok ? 'notice success' : 'notice error';
      feedback.textContent = response.ok
        ? (result.message || 'Đã cập nhật hồ sơ.')
        : (result.message || 'Không thể cập nhật hồ sơ. Vui lòng kiểm tra và thử lại.');
    } catch {
      feedback.className = 'notice error';
      feedback.textContent = 'Không thể kết nối để cập nhật hồ sơ.';
    } finally {
      feedback.hidden = false;
      submitButton.disabled = false;
    }
  });
});

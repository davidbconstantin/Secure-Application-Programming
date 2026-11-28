// Use textContent so URL fragments are displayed as text, not HTML.
document.getElementById('preview').textContent = location.hash.slice(1);

const me = await fetch('/api/me').then(r => r.ok ? r.json() : null);
if (me?.role === 'admin') document.querySelector('#admin').hidden = false;

if (me) {
  const notes = await fetch('/api/notes').then(r => r.json());
  for (const note of notes) {
    const item = document.createElement('li');
    item.textContent = note.text;
    document.querySelector('#notes').append(item);
  }
}


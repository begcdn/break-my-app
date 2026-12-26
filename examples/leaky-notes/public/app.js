const OPENAI_API_KEY = 'sk-proj-q7Lm2Xv9RtB4nKc8WzPd3HsY6fJa1GeU';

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

export const summarize = text => fetch('https://api.openai.com/v1/responses', {
  method: 'POST',
  headers: { authorization: `Bearer ${OPENAI_API_KEY}`, 'content-type': 'application/json' },
  body: JSON.stringify({ model: 'gpt-5-mini', input: `Summarize: ${text}` }),
});

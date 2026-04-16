const baseUrl = '/api';

// --- Security: HTML escaping helper to prevent DOM-based XSS ---
function escapeHtml(str) {
    if (typeof str !== 'string') return '';
    const div = document.createElement('div');
    div.appendChild(document.createTextNode(str));
    return div.innerHTML;
}

function showSection(id) {
    document.querySelectorAll('main > section').forEach(sec => sec.style.display = 'none');
    document.getElementById(id).style.display = 'block';
    
    if(id === 'feedback') loadFeedback();
    if(id === 'transcript') loadTranscript();
}

async function login(e) {
    e.preventDefault();
    const u = document.getElementById('username').value;
    const p = document.getElementById('password').value;
    try {
        const res = await fetch(`${baseUrl}/login`, {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            credentials: 'same-origin',
            body: JSON.stringify({ username: u, password: p })
        });
        const data = await res.json();
        if(res.ok && data.success) {
            document.getElementById('navbar').style.display = 'block';
            document.getElementById('user-display-name').textContent = u;
            showSection('dashboard');
        } else {
            document.getElementById('login-error').textContent = data.message || 'Login failed.';
        }
    } catch(err) {
        document.getElementById('login-error').textContent = "Network Error!";
    }
}

async function logout() {
    await fetch(`${baseUrl}/logout`, { method: 'POST', credentials: 'same-origin' });
    document.getElementById('navbar').style.display = 'none';
    showSection('login-section');
    document.getElementById('username').value = '';
    document.getElementById('password').value = '';
    document.getElementById('login-error').textContent = '';
}

async function searchCourse(e) {
    e.preventDefault();
    const q = document.getElementById('searchInput').value;

    const res = await fetch(`${baseUrl}/courses/search?q=${encodeURIComponent(q)}`, {
        headers: { 'Accept': 'application/json' },
        credentials: 'same-origin'
    });

    if (!res.ok) {
        document.getElementById('searchResults').textContent = 'Search failed.';
        return;
    }

    const data = await res.json();
    const container = document.getElementById('searchResults');
    container.innerHTML = '';

    const heading = document.createElement('h3');
    heading.textContent = `Search Results for Course: ${q}`;
    container.appendChild(heading);

    const ul = document.createElement('ul');
    if (Array.isArray(data.results)) {
        data.results.forEach(r => {
            const li = document.createElement('li');
            li.textContent = r.course_name;
            ul.appendChild(li);
        });
    }
    container.appendChild(ul);
}

async function loadTranscript() {
    const res = await fetch(`${baseUrl}/transcript`, { credentials: 'same-origin' });
    const data = await res.json();
    
    const tbody = document.querySelector('#transcriptTable tbody');
    tbody.innerHTML = '';
    if(Array.isArray(data)) {
        data.forEach(row => {
            const tr = document.createElement('tr');
            ['course_name', 'grade', 'comments'].forEach(key => {
                const td = document.createElement('td');
                td.textContent = row[key] || '';
                tr.appendChild(td);
            });
            tbody.appendChild(tr);
        });
    }
}

async function postFeedback(e) {
    e.preventDefault();
    const c = document.getElementById('fbCourse').value;
    const msg = document.getElementById('fbComment').value;
    
    await fetch(`${baseUrl}/feedback`, {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        credentials: 'same-origin',
        body: JSON.stringify({ course_name: c, comment: msg })
    });
    
    document.getElementById('fbCourse').value = '';
    document.getElementById('fbComment').value = '';
    loadFeedback();
}

async function loadFeedback() {
    const res = await fetch(`${baseUrl}/feedback`, { credentials: 'same-origin' });
    const data = await res.json();
    const list = document.getElementById('feedbackList');
    list.innerHTML = '';
    if(Array.isArray(data)) {
        data.forEach(item => {
            const div = document.createElement('div');
            div.className = 'feedback-item';

            const strong = document.createElement('strong');
            strong.textContent = item.username;
            div.appendChild(strong);

            const courseSpan = document.createTextNode(` (${item.course_name}): `);
            div.appendChild(courseSpan);

            div.appendChild(document.createElement('br'));

            const commentSpan = document.createTextNode(item.comment);
            div.appendChild(commentSpan);

            list.appendChild(div);
        });
    }
}

async function updateProfile(e) {
    e.preventDefault();
    const bio = document.getElementById('profileBio').value;
    
    const res = await fetch(`${baseUrl}/profile/update`, {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        credentials: 'same-origin',
        body: JSON.stringify({ profile_bio: bio })
    });
    if(res.ok) alert('Profile saved!');
}

async function uploadDocument(e) {
    e.preventDefault();
    const formData = new FormData(document.getElementById('uploadForm'));
    const res = await fetch(`${baseUrl}/upload-submission`, {
        method: 'POST',
        credentials: 'same-origin',
        body: formData
    });
    const data = await res.json();
    if(data.success) {
        document.getElementById('uploadResult').textContent = "File uploaded successfully.";
    }
}

async function pingServer(e) {
    e.preventDefault();
    const host = document.getElementById('pingHost').value;
    const res = await fetch(`${baseUrl}/system/diagnostics`, {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        credentials: 'same-origin',
        body: JSON.stringify({ host })
    });
    const data = await res.json();
    const resultBox = document.getElementById('pingResult');
    resultBox.style.display = 'block';
    resultBox.textContent = data.output;
}

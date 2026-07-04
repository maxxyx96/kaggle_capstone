document.addEventListener('DOMContentLoaded', () => {
    // Initialize Lucide Icons
    lucide.createIcons();

    // DOM Elements
    const scanForm = document.getElementById('scan-form');
    const scanInput = document.getElementById('scan-input');
    const scanBtn = document.getElementById('scan-btn');
    const agentLink = document.getElementById('agent-link');
    const agentEmail = document.getElementById('agent-email');
    const agentPhone = document.getElementById('agent-phone');
    const exampleTags = document.querySelectorAll('.example-tag');

    const consoleCard = document.getElementById('console-card');
    const consoleBody = document.getElementById('console-body');
    const consoleSpinner = document.getElementById('console-spinner');
    const consoleTitle = document.getElementById('console-title');

    const resultCard = document.getElementById('result-card');
    const btnReset = document.getElementById('btn-reset');
    const verdictBadge = document.getElementById('verdict-badge');
    const verdictLabel = document.getElementById('verdict-label');
    const verdictScore = document.getElementById('verdict-score');
    const assignedAgentName = document.getElementById('assigned-agent-name');
    const findingsList = document.getElementById('findings-list');
    const actionsList = document.getElementById('actions-list');

    // State Variables
    let isScanning = false;

    // Real-time Input Type Detection
    function detectInputType(value) {
        const val = value.trim();
        if (!val) return 'link'; // Default visual focus

        // Email check
        if (val.includes('@')) {
            return 'email';
        }

        // Phone check: starts with +, or digits and has minimal phone character structure
        const digitsOnly = val.replace(/[^\d]/g, '');
        const phoneRegex = /^\+?[\d\s\-\(\)\.]+$/;
        if (phoneRegex.test(val) && digitsOnly.length >= 7 && digitsOnly.length <= 15) {
            return 'phone';
        }

        // Default to Link
        return 'link';
    }

    function updateAgentHighlight() {
        const value = scanInput.value;
        const detectedType = detectInputType(value);

        // Reset pills
        agentLink.classList.remove('active');
        agentEmail.classList.remove('active');
        agentPhone.classList.remove('active');

        // Highlight matching pill
        if (detectedType === 'link') {
            agentLink.classList.add('active');
        } else if (detectedType === 'email') {
            agentEmail.classList.add('active');
        } else if (detectedType === 'phone') {
            agentPhone.classList.add('active');
        }
    }

    // Attach detection listeners
    scanInput.addEventListener('input', updateAgentHighlight);
    scanInput.addEventListener('change', updateAgentHighlight);

    const defaultExamples = [
        "https://secure-chase-update.xyz/login",
        "billing-alert@gmail.com",
        "+44-70-1234-5678"
    ];

    // Click on Agent Pills to prefill example input and focus
    agentLink.addEventListener('click', () => {
        if (isScanning) return;
        const currentVal = scanInput.value.trim();
        if (!currentVal || defaultExamples.includes(currentVal)) {
            scanInput.value = "https://secure-chase-update.xyz/login";
            updateAgentHighlight();
        }
        scanInput.focus();
    });

    agentEmail.addEventListener('click', () => {
        if (isScanning) return;
        const currentVal = scanInput.value.trim();
        if (!currentVal || defaultExamples.includes(currentVal)) {
            scanInput.value = "billing-alert@gmail.com";
            updateAgentHighlight();
        }
        scanInput.focus();
    });

    agentPhone.addEventListener('click', () => {
        if (isScanning) return;
        const currentVal = scanInput.value.trim();
        if (!currentVal || defaultExamples.includes(currentVal)) {
            scanInput.value = "+44-70-1234-5678";
            updateAgentHighlight();
        }
        scanInput.focus();
    });

    // Click on Examples
    exampleTags.forEach(tag => {
        tag.addEventListener('click', (e) => {
            e.preventDefault();
            if (isScanning) return;
            scanInput.value = tag.getAttribute('data-value');
            updateAgentHighlight();
            scanForm.dispatchEvent(new Event('submit'));
        });
    });

    // Reset UI for New Scan
    btnReset.addEventListener('click', () => {
        scanInput.value = '';
        updateAgentHighlight();
        resultCard.classList.add('hidden');
        consoleCard.classList.add('hidden');
        scanInput.focus();
    });

    // Write line to terminal console
    function writeConsoleLine(text, type = 'info', isDone = false) {
        const line = document.createElement('div');
        line.className = `console-line ${type}`;
        if (isDone) {
            line.innerHTML = `[OK] ${text}`;
        } else {
            line.innerHTML = `&gt; ${text}`;
        }
        
        // Remove cursor class from other lines
        const previousCursor = consoleBody.querySelector('.cursor');
        if (previousCursor) {
            previousCursor.classList.remove('cursor');
        }
        
        line.classList.add('cursor');
        consoleBody.appendChild(line);
        consoleBody.scrollTop = consoleBody.scrollHeight;
    }

    // Form Submission / Scanning logic
    scanForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        const value = scanInput.value.trim();
        if (!value || isScanning) return;

        isScanning = true;
        scanBtn.disabled = true;
        
        // Hide previous result card
        resultCard.classList.add('hidden');
        
        // Show console card and start spinner
        consoleCard.classList.remove('hidden');
        consoleSpinner.classList.remove('hidden');
        consoleBody.innerHTML = '';
        
        // Setup console title base on type
        const type = detectInputType(value);
        const agentName = type === 'link' ? 'Cortex-Link' : type === 'email' ? 'Shield-Mail' : 'Signal-Guard';
        consoleTitle.innerText = `Agent [${agentName}] - Analyzing Target`;

        writeConsoleLine(`Target identified: "${value}"`, 'info');
        writeConsoleLine(`Initializing security agent protocol...`, 'info');

        try {
            // Trigger API request
            const response = await fetch('/api/detect', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ input: value })
            });

            if (!response.ok) {
                const errData = await response.json();
                throw new Error(errData.error || 'Server returned an error');
            }

            const data = await response.json();
            
            // Print active scanning engine diagnostic
            const engine = data.is_simulated ? "Built-in Heuristics Engine" : "Gemini 2.5 Flash";
            writeConsoleLine(`Security Core: ${engine} active.`, 'info', true);
            
            // We have the data, let's simulate the steps with a slight visual delay
            const steps = data.steps || ['Analyzing threat indices...', 'Evaluating heuristics...'];
            
            for (let i = 0; i < steps.length; i++) {
                await new Promise(resolve => setTimeout(resolve, 350 + Math.random() * 200));
                writeConsoleLine(steps[i], 'info', true);
            }

            // Final delay before showing results
            await new Promise(resolve => setTimeout(resolve, 500));
            writeConsoleLine("Threat analysis completed. Synthesizing risk vector matrix...", 'done');
            await new Promise(resolve => setTimeout(resolve, 400));
            
            // Hide spinner and console cursor
            consoleSpinner.classList.add('hidden');
            const finalCursor = consoleBody.querySelector('.cursor');
            if (finalCursor) finalCursor.classList.remove('cursor');

            // Render Results
            renderResults(data);

        } catch (error) {
            console.error(error);
            consoleSpinner.classList.add('hidden');
            writeConsoleLine(`ERROR: ${error.message}`, 'danger');
            writeConsoleLine('Scan terminated prematurely.', 'danger');
            
            // Clean cursor
            const finalCursor = consoleBody.querySelector('.cursor');
            if (finalCursor) finalCursor.classList.remove('cursor');
        } finally {
            isScanning = false;
            scanBtn.disabled = false;
        }
    });

    function renderResults(data) {
        // Reset classes
        verdictBadge.className = 'verdict-badge';
        resultCard.classList.remove('verdict-safe-theme');
        
        // Setup Verdict colors & badges
        const verdict = data.verdict ? data.verdict.toUpperCase() : 'SUSPICIOUS';
        const confidencePct = Math.round(data.confidence * 100);
        
        if (verdict === 'SAFE') {
            verdictBadge.classList.add('verdict-safe');
            resultCard.classList.add('verdict-safe-theme');
        } else if (verdict === 'SUSPICIOUS') {
            verdictBadge.classList.add('verdict-suspicious');
        } else {
            verdictBadge.classList.add('verdict-dangerous');
        }

        verdictLabel.innerText = verdict;
        verdictScore.innerText = `Confidence: ${confidencePct}%`;
        assignedAgentName.innerText = data.agent_name || 'Guardian Agent';

        // Clear and Populate Findings
        findingsList.innerHTML = '';
        if (data.details && data.details.length > 0) {
            data.details.forEach(detail => {
                const li = document.createElement('li');
                li.innerText = detail;
                findingsList.appendChild(li);
            });
        } else {
            const li = document.createElement('li');
            li.innerText = 'No threat patterns detected by heuristic scanning.';
            findingsList.appendChild(li);
        }

        // Clear and Populate Actions
        actionsList.innerHTML = '';
        if (data.recommendations && data.recommendations.length > 0) {
            data.recommendations.forEach(action => {
                const li = document.createElement('li');
                li.innerText = action;
                actionsList.appendChild(li);
            });
        } else {
            const li = document.createElement('li');
            li.innerText = 'Verify connection details manually before executing transactions.';
            actionsList.appendChild(li);
        }

        // Refresh icons inside result card if any
        lucide.createIcons();

        // Load community comments for this target
        loadTargetReports(data.original_input);

        // Reveal Results Card
        resultCard.classList.remove('hidden');
        resultCard.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }

    // --- Community Reporting & Comments UI Functions ---

    // 1. Character Counter for Report Comment
    const reportComment = document.getElementById('report-comment');
    const charCount = document.getElementById('char-count');
    if (reportComment && charCount) {
        reportComment.addEventListener('input', () => {
            charCount.innerText = reportComment.value.length;
        });
    }

    // Helper: Build a report card HTML element
    function createReportCardHTML(report, showTarget = false) {
        const dateStr = report.timestamp || '';
        const verdictClass = report.verdict === 'SCAM' ? 'scam' : 'safe';
        const verdictLabelText = report.verdict === 'SCAM' ? 'SCAM' : 'SAFE';
        
        return `
            <div class="report-card">
                <div class="report-card-header">
                    <div class="report-meta">
                        ${showTarget ? `<span class="report-target">${escapeHtml(report.target)}</span>` : ''}
                        <span class="report-time">${escapeHtml(dateStr)}</span>
                    </div>
                    <div class="report-badges">
                        <span class="target-badge">${escapeHtml(report.input_type)}</span>
                        <span class="verdict-tag ${verdictClass}">${verdictLabelText}</span>
                    </div>
                </div>
                <div class="report-comment">${escapeHtml(report.comment)}</div>
            </div>
        `;
    }

    function escapeHtml(text) {
        if (!text) return '';
        return text
            .toString()
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#039;");
    }

    // 2. Fetch and Render Target-Specific Comments
    async function loadTargetReports(target) {
        try {
            const response = await fetch(`/api/reports?target=${encodeURIComponent(target)}`);
            if (!response.ok) throw new Error('Failed to fetch comments.');
            
            const reports = await response.json();
            const feedContainer = document.getElementById('target-reports-feed');
            if (!feedContainer) return;
            
            if (reports.length === 0) {
                feedContainer.innerHTML = `<p class="no-reports">No community reports submitted for this target yet.</p>`;
            } else {
                feedContainer.innerHTML = reports.map(r => createReportCardHTML(r, false)).join('');
            }
        } catch (err) {
            console.error(err);
            const feedContainer = document.getElementById('target-reports-feed');
            if (feedContainer) {
                feedContainer.innerHTML = `<p class="no-reports" style="color: var(--danger);">Failed to load comments.</p>`;
            }
        }
    }

    // 3. Submit Report Form
    const reportForm = document.getElementById('report-form');
    const reportFormError = document.getElementById('report-form-error');

    if (reportForm) {
        reportForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const comment = reportComment.value.trim();
            const target = scanInput.value.trim();
            
            // Get selected verdict
            const verdictOption = document.querySelector('input[name="report-verdict"]:checked');
            if (!verdictOption) return;
            const verdict = verdictOption.value;

            if (!target) return;

            // Client-side regex sanitation: alphanumeric, spaces, common punctuation (+ : @ [ ] _ allowed)
            const sanitationRegex = /^[a-zA-Z0-9\s\.,!\?\'"\(\)\-\+:@\[\]_]+$/;
            if (!sanitationRegex.test(comment)) {
                reportFormError.innerText = "Comment contains invalid characters. Only letters, numbers, spaces, and common punctuation (. , ! ? ' \" ( ) - + : @ [ ] _) are allowed.";
                reportFormError.classList.remove('hidden');
                return;
            }

            reportFormError.classList.add('hidden');
            const submitBtn = reportForm.querySelector('button[type="submit"]');
            submitBtn.disabled = true;

            try {
                const response = await fetch('/api/report', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ target, verdict, comment })
                });

                if (!response.ok) {
                    const errData = await response.json();
                    throw new Error(errData.error || 'Server rejected report.');
                }

                // Success!
                reportForm.reset();
                if (charCount) charCount.innerText = '0';
                
                // Reload reports
                await loadTargetReports(target);
                
                // Reload global activity feed
                const activeTab = document.querySelector('.feed-tab.active');
                const type = activeTab ? activeTab.getAttribute('data-type') : 'all';
                await loadGlobalReports(type);

            } catch (err) {
                console.error(err);
                reportFormError.innerText = err.message;
                reportFormError.classList.remove('hidden');
            } finally {
                submitBtn.disabled = false;
            }
        });
    }

    // 4. Fetch and Render Global Activity Feed
    async function loadGlobalReports(type = 'all') {
        const feedContainer = document.getElementById('global-reports-feed');
        if (!feedContainer) return;

        try {
            const queryParam = type === 'all' ? '' : `?input_type=${type}`;
            const response = await fetch(`/api/reports${queryParam}`);
            if (!response.ok) throw new Error('Failed to fetch global reports.');

            const reports = await response.json();
            
            if (reports.length === 0) {
                feedContainer.innerHTML = `<p class="no-reports" style="grid-column: 1 / -1;">No reports recorded in this category yet.</p>`;
            } else {
                feedContainer.innerHTML = reports.map(r => createReportCardHTML(r, true)).join('');
            }
        } catch (err) {
            console.error(err);
            feedContainer.innerHTML = `<p class="no-reports" style="color: var(--danger); grid-column: 1 / -1;">Failed to load activity feed.</p>`;
        }
    }

    // 5. Global Activity Feed Tab switching
    const feedTabs = document.querySelectorAll('.feed-tab');
    feedTabs.forEach(tab => {
        tab.addEventListener('click', (e) => {
            e.preventDefault();
            feedTabs.forEach(t => t.classList.remove('active'));
            tab.classList.add('active');
            
            const type = tab.getAttribute('data-type');
            loadGlobalReports(type);
        });
    });

    // Initialize global reports feed on load
    loadGlobalReports('all');
});

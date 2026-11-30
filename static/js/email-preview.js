window.SpamProtection = window.SpamProtection || {};

SpamProtection.emailPreview = (function () {
    const CSP = "default-src 'none'; img-src data:; style-src 'unsafe-inline'; font-src data:; media-src 'none'; frame-src 'none'; connect-src 'none'; base-uri 'none'; form-action 'none'";
    const IMAGE_CSP = "default-src 'none'; img-src https: http: data:; style-src 'unsafe-inline'; font-src data:; media-src 'none'; frame-src 'none'; connect-src 'none'; base-uri 'none'; form-action 'none'";

    function escapeHtml(value) {
        return String(value || '').replace(/[&<>"']/g, function (character) {
            return {'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[character];
        });
    }

    function currentTheme() {
        if (window.SpamProtectionTheme) return window.SpamProtectionTheme.theme;
        const selected = document.documentElement.getAttribute('data-bs-theme');
        if (selected === 'light' || selected === 'dark') return selected;
        return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
    }

    const BLOCKED_IMAGE = 'data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7';

    function parkRemoteImages(doc) {
        let count = 0;
        doc.querySelectorAll('img[src]').forEach(function (image) {
            const source = image.getAttribute('src');
            if (!/^https?:\/\//i.test(source)) return;
            image.setAttribute('data-gmail-src', source);
            image.setAttribute('data-gmail-blocked', '1');
            image.setAttribute('src', BLOCKED_IMAGE);
            count += 1;
        });
        return count;
    }

    function revealRemoteImages(doc) {
        let count = 0;
        doc.querySelectorAll('img[data-gmail-src]').forEach(function (image) {
            const source = image.getAttribute('data-gmail-src');
            let url;
            try {
                url = new URL(source, doc.baseURI);
            } catch (error) {
                return;
            }
            if (!['http:', 'https:'].includes(url.protocol)) return;
            image.setAttribute('src', source);
            image.removeAttribute('data-gmail-blocked');
            image.removeAttribute('data-gmail-src');
            count += 1;
        });
        return count;
    }

    function previewDocument(email, allowRemoteImages) {
        const theme = currentTheme();
        let body;
        if (email.body_type === 'html' && email.body_html) {
            body = email.body_html;
        } else if (email.body_text) {
            body = '<pre style="white-space:pre-wrap;font:inherit">' + escapeHtml(email.body_text) + '</pre>';
        } else {
            body = '<p style="color:#64748b">No displayable content available.</p>' +
                (email.snippet ? '<p>' + escapeHtml(email.snippet) + '</p>' : '');
        }
        return '<!doctype html><html lang="en" data-theme="' + theme + '" style="margin:0!important;padding:0!important;min-height:0!important;height:auto!important;display:block!important"><head>' +
            '<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">' +
            '<meta http-equiv="Content-Security-Policy" content="' + (allowRemoteImages ? IMAGE_CSP : CSP) + '">' +
            '<style>html{-webkit-text-size-adjust:100%;color-scheme:light}' +
            'html[data-theme="dark"]{color-scheme:dark}' +
            'body{background:#fff;color:#202124;font:14px/1.5 Arial,Helvetica,sans-serif;overflow-wrap:break-word}' +
            'html[data-theme="dark"] body{background:#121212;color:#e5e7eb}' +
            'img{max-width:100%;height:auto}table{max-width:100%;border-collapse:collapse}' +
            '#emailPreviewContent *{box-sizing:border-box!important;max-width:100%!important;min-width:0!important}' +
            '#emailPreviewContent pre{white-space:pre-wrap!important;overflow-wrap:anywhere!important}' +
            'a{color:#1155cc}html[data-theme="dark"] a{color:#7dd3fc}</style></head>' +
            '<body style="margin:0!important;padding-block:16px 0!important;padding-inline:16px!important;min-height:0!important;height:auto!important;display:block!important">' +
            '<div id="emailPreviewContent" style="padding-block-end:24px!important;min-height:0!important;height:auto!important">' + body + '</div></body></html>';
    }

    function mount(container, email) {
        if (!container) return null;
        if (container._previewCleanup) container._previewCleanup();
        const iframe = document.createElement('iframe');
        iframe.className = 'email-body-frame';
        iframe.title = 'Email content';
        iframe.setAttribute('sandbox', 'allow-same-origin');
        iframe.srcdoc = previewDocument(email);
        container.replaceChildren(iframe);
        let resizeFrame = 0;
        let remoteImagesAllowed = false;
        let unsubscribeTheme = null;

        function resize() {
            resizeFrame = 0;
            try {
                const doc = iframe.contentDocument;
                if (!doc || !doc.body) return;
                const content = doc.getElementById('emailPreviewContent');
                const contentHeight = Math.max(doc.body.scrollHeight,
                    doc.body.offsetHeight,
                    content ? content.scrollHeight : 0,
                    content ? content.offsetHeight : 0);
                const viewportHeight = doc.documentElement.clientHeight;
                const documentHeight = doc.documentElement.scrollHeight;
                const height = Math.ceil(Math.max(contentHeight,
                    documentHeight > viewportHeight ? documentHeight : contentHeight));
                const nextHeight = height + 'px';
                if (nextHeight === iframe.style.height) return;
                iframe.style.height = nextHeight;
            } catch (error) {
                return;
            }
        }

        function scheduleResize() {
            if (!resizeFrame) resizeFrame = requestAnimationFrame(resize);
        }

        function blockedImages() {
            try {
                return Array.from(iframe.contentDocument.querySelectorAll('img[data-gmail-src]'));
            } catch (error) {
                return [];
            }
        }

        function updateConsent() {
            const bar = document.getElementById('imgConsentBar');
            const note = document.getElementById('imgConsentNote');
            const count = blockedImages().length;
            if (!bar) return;
            bar.classList.toggle('d-none', count === 0);
            bar.style.display = count ? 'flex' : 'none';
            if (note && count) {
                note.textContent = 'Loading them tells the sender you opened this message.';
            }
        }

        function watchRemoteImages(doc) {
            doc.querySelectorAll('img[data-gmail-src]').forEach(function (image) {
                image.addEventListener('load', scheduleResize);
                image.addEventListener('error', scheduleResize);
            });
        }

        function onLoad() {
            const doc = iframe.contentDocument;
            if (!doc) return;
            doc.addEventListener('click', onLink);
            doc.addEventListener('auxclick', onLink);
            const content = doc.getElementById('emailPreviewContent');
            if (content && content.lastElementChild) {
                content.lastElementChild.style.setProperty('margin-block-end', '0', 'important');
            }
            if (remoteImagesAllowed) {
                watchRemoteImages(doc);
                revealRemoteImages(doc);
            } else {
                parkRemoteImages(doc);
            }
            resize();
            updateConsent();
        }

        function onLink(event) {
            if (event.type === 'auxclick' && event.button !== 1) return;
            const anchor = event.target.closest && event.target.closest('a[href]');
            if (!anchor) return;
            event.preventDefault();
        }

        iframe.addEventListener('load', onLoad);
        window.addEventListener('resize', scheduleResize);
        if (window.SpamProtectionTheme && typeof window.SpamProtectionTheme.subscribe === 'function') {
            unsubscribeTheme = window.SpamProtectionTheme.subscribe(function () {
                iframe.srcdoc = previewDocument(email, remoteImagesAllowed);
            });
        }
        const button = document.getElementById('displayImagesBtn');
        if (button) {
            button.onclick = function () {
                const count = blockedImages().length;
                if (!count) return;
                remoteImagesAllowed = true;
                iframe.srcdoc = previewDocument(email, true);
                const bar = document.getElementById('imgConsentBar');
                if (bar) {
                    bar.classList.add('d-none');
                    bar.style.display = 'none';
                }
                const note = document.getElementById('imgConsentNote');
                if (note) note.textContent = count + ' image(s) loading.';
            };
        }
        const delayedResize = setTimeout(resize, 300);
        container._previewCleanup = function () {
            clearTimeout(delayedResize);
            if (resizeFrame) cancelAnimationFrame(resizeFrame);
            resizeFrame = 0;
            iframe.removeEventListener('load', onLoad);
            let doc = null;
            try {
                doc = iframe.contentDocument;
            } catch (error) {
                doc = null;
            }
            if (doc) {
                doc.removeEventListener('click', onLink);
                doc.removeEventListener('auxclick', onLink);
            }
            window.removeEventListener('resize', scheduleResize);
            if (unsubscribeTheme) unsubscribeTheme();
            if (button) button.onclick = null;
        };
        return iframe;
    }

    function element(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined) node.textContent = text;
        return node;
    }

    function retryButton(panel, kind, label) {
        const button = element('button', 'signal-retry', label);
        button.type = 'button';
        button.dataset.recheck = kind;
        button.setAttribute('aria-label', label + ' for this email');
        panel.appendChild(button);
    }

    function fileSize(size) {
        const bytes = Number(size) || 0;
        if (!bytes) return 'size unknown';
        if (bytes < 1024) return bytes + ' B';
        if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
        return (bytes / (1024 * 1024)).toFixed(1) + ' MB';
    }

    function statusText(status) {
        return ({
            image_only: 'image, not classified (OCR required)',
            unsupported: 'unsupported type; bytes not loaded',
            skipped_size: 'too large; bytes not loaded',
            skipped_total_limit: 'email byte limit reached; bytes not loaded',
            failed: 'download failed; no threat assumed',
            timeout: 'download timed out; retry available; no threat assumed',
            corrupt: 'unreadable file; no threat assumed',
            dependency_missing: 'parser unavailable; no threat assumed',
            not_loaded: 'not loaded; no threat assumed',
            empty: 'no readable text',
        })[status] || status || 'not checked';
    }

    function renderSignals(container, breakdown, emailId) {
        if (!container) return;
        const risk = breakdown || {};
        const domain = risk.domain_evidence || {};
        const attachments = risk.attachment_findings || {};
        const signalId = emailId || 'detail';
        container.replaceChildren();
        container.dataset.emailId = signalId;

        const head = element('div', 'signal-panel-head');
        const headCopy = element('div');
        headCopy.appendChild(element('div', 'signal-panel-title', 'Signal evidence'));
        headCopy.appendChild(element('p', 'signal-panel-copy',
            'Authentication and file checks for this email'));
        head.appendChild(headCopy);
        const headIcon = element('i', 'fas fa-shield-halved');
        headIcon.setAttribute('aria-hidden', 'true');
        head.appendChild(headIcon);
        container.appendChild(head);

        function evidenceBlock(id, title, iconClass) {
            const block = element('section', 'signal-block');
            block.setAttribute('aria-labelledby', id);
            const blockHead = element('div', 'signal-block-head');
            const icon = element('i', iconClass);
            icon.setAttribute('aria-hidden', 'true');
            const heading = element('h6', 'signal-label', title);
            heading.id = id;
            blockHead.append(icon, heading);
            block.appendChild(blockHead);
            return block;
        }

        const grid = element('div', 'signal-grid');
        const domainBlock = evidenceBlock('signal-domain-' + signalId,
            'Domain evidence', 'fas fa-globe');
        const domainFacts = element('div', 'signal-facts');
        if (!Object.keys(domain).length || domain.status === 'unavailable') {
            domainFacts.appendChild(element('span', 'signal-empty', 'No reputation data yet'));
        } else {
            domainFacts.appendChild(element('span', 'signal-value',
                'SPF ' + (domain.spf || 'none') + ' · DKIM ' + (domain.dkim || 'none') +
                ' · DMARC ' + (domain.dmarc || 'none')));
            const mx = domain.mx === true ? 'present' : (domain.mx === false ? 'absent' : 'unknown');
            domainFacts.appendChild(element('span', 'signal-sub',
                'MX ' + mx + ' · age ' + (domain.age_days === null || domain.age_days === undefined ? 'unknown' : domain.age_days) + ' days'));
        }
        (domain.reasons || []).forEach(function (reason) {
            domainFacts.appendChild(element('span', 'signal-sub', reason));
        });
        domainBlock.appendChild(domainFacts);
        retryButton(domainBlock, 'domain', 'Recheck');
        grid.appendChild(domainBlock);

        const attachmentBlock = evidenceBlock('signal-attachments-' + signalId,
            'Attachment evidence', 'fas fa-paperclip');
        const attachmentFacts = element('div', 'signal-facts');
        if (!Object.keys(attachments).length || attachments.status === 'empty') {
            attachmentFacts.appendChild(element('span', 'signal-empty', 'No attachment findings'));
        } else if (attachments.status === 'unavailable') {
            attachmentFacts.appendChild(element('span', 'signal-empty', 'Files unreadable; no threat assumed'));
        } else if (attachments.status === 'unsupported') {
            attachmentFacts.appendChild(element('span', 'signal-empty', 'Unsupported file types; bytes not loaded'));
        } else if (attachments.status === 'image_only') {
            attachmentFacts.appendChild(element('span', 'signal-value',
                'Image format checked; visual content not classified (OCR required)'));
        } else {
            attachmentFacts.appendChild(element('span', 'signal-value',
                (attachments.scanned || 0) + ' of ' + (attachments.count || 0) + ' file(s) scanned'));
        }
        if (attachments.attachment_model_boost) {
            attachmentFacts.appendChild(element('span', 'signal-sub',
                'Attachment classification risk contribution: +' + attachments.attachment_model_boost));
        }
        if (attachments.snippet) {
            attachmentFacts.appendChild(element('span', 'signal-sub', 'Text: ' + attachments.snippet));
        }
        const classifications = {};
        (attachments.classifications || []).forEach(function (row) {
            classifications[row.filename] = row;
        });
        (attachments.findings || []).forEach(function (file) {
            const classification = classifications[file.filename] || {};
            const type = file.mime_type || file.extension || 'unknown type';
            const fileRow = element('div', 'signal-file');
            fileRow.appendChild(element('span', 'signal-sub',
                (file.filename || 'Unnamed file') + ': ' + type + ' · ' + fileSize(file.size)));
            if (classification.category) {
                fileRow.appendChild(element('span', 'signal-sub',
                    classification.category + ' at ' + Math.round(classification.confidence || 0) +
                    '% · risk ' + (classification.risk_score || 0) +
                    (classification.risk_contribution ? ' · contribution +' + classification.risk_contribution : '')));
            } else {
                fileRow.appendChild(element('span', 'signal-sub', statusText(file.status)));
            }
            if (file.status === 'image_only' && file.validated) {
                const dimensions = file.image_width && file.image_height
                    ? ' · ' + file.image_width + ' × ' + file.image_height + ' px' : '';
                fileRow.appendChild(element('span', 'signal-sub',
                    String(file.image_format || 'image').toUpperCase() + ' format validated' +
                    dimensions + ' · visual content not classified (OCR required)'));
            }
            attachmentFacts.appendChild(fileRow);
        });
        (attachments.reasons || []).forEach(function (reason) {
            attachmentFacts.appendChild(element('span', 'signal-sub', reason));
        });
        attachmentBlock.appendChild(attachmentFacts);
        retryButton(attachmentBlock, 'attachments', 'Recheck');
        grid.appendChild(attachmentBlock);
        container.appendChild(grid);

        const notice = element('div', 'signal-refresh-notice');
        notice.dataset.signalStatus = '';
        notice.setAttribute('role', 'status');
        notice.setAttribute('aria-live', 'polite');
        if (risk.signal_refresh && risk.signal_refresh.risk_score_status === 'recomputed') {
            notice.textContent = 'Attachment evidence refreshed; risk ' +
                (risk.signal_refresh.risk_score_before_refresh || 0) + ' to ' +
                (risk.signal_refresh.risk_score_after_refresh || 0) + ', and urgency recomputed.';
        } else if (risk.signal_refresh && risk.signal_refresh.risk_score_status === 'not_recomputed') {
            notice.textContent = risk.signal_refresh.source === 'detail_view'
                ? 'Attachment evidence was loaded for this view; displayed risk score is from the original scan.'
                : 'Evidence refreshed; displayed risk score is from the original scan.';
        }
        container.appendChild(notice);
    }

    document.addEventListener('DOMContentLoaded', function () {
        const source = document.getElementById('emailBodyData');
        const container = document.getElementById('emailBodyContainer');
        if (source && container) {
            mount(container, {
                body_type: source.dataset.bodyType,
                body_html: source.dataset.bodyHtml,
                body_text: source.dataset.bodyText,
                snippet: source.dataset.snippet,
            });
        }
    });

    document.addEventListener('click', async function (event) {
        const button = event.target.closest('[data-recheck]');
        if (!button) return;
        const panel = button.closest('[data-signal-panel]');
        const emailId = panel && panel.dataset.emailId;
        if (!emailId || button.disabled) return;
        const kind = button.dataset.recheck;
        const endpoint = kind === 'domain'
            ? '/email/' + encodeURIComponent(emailId) + '/domain/recheck'
            : '/email/' + encodeURIComponent(emailId) + '/attachments/retry';
        const status = panel.querySelector('[data-signal-status]');
        const original = button.textContent;
        button.disabled = true;
        button.textContent = kind === 'domain' ? 'Checking…' : 'Rechecking…';
        if (status) status.textContent = kind === 'domain'
            ? 'Checking current sender-domain evidence…'
            : 'Loading current attachment evidence within the size limits…';
        try {
            const result = await SpamProtection.post(endpoint, {});
            if (!result.data || !result.data.ok) throw new Error('Refresh failed');
            if (status) status.textContent = result.data.message || 'Evidence refreshed.';
            if (panel.id === 'modalSignalPanel' && typeof loadEmailContent === 'function') {
                loadEmailContent(emailId);
            } else {
                window.location.reload();
            }
        } catch (error) {
            button.disabled = false;
            button.textContent = original;
            if (status) {
                status.textContent = error && error.message
                    ? error.message : 'Refresh failed. Please try again.';
            }
        }
    });

    return {mount: mount, renderSignals: renderSignals};
}());

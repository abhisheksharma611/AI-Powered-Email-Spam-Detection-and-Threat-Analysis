(function () {
    'use strict';

    const api = window.SpamProtection;

    function messageFor(reason) {
        const messages = {
            csrf_invalid: 'Your session expired. Reload the page and try again.',
            review_not_found: 'This review expired or changed. Review the selection again.',
            email_not_found: 'One of the selected emails is no longer available.',
            write_access_required: 'Reconnect Gmail with modify access before continuing.',
            confirmation_required: 'Type DELETE exactly to move to Trash and schedule the 24-hour purge.',
            consent_required: 'This consent is no longer valid. Review the selection again.',
            action_in_progress: 'This action is still running. Check the action history before retrying.',
            delete_not_cancelable: 'The purge already started or was canceled; cancellation is no longer available.',
            undo_expired: 'The 24-hour undo window has expired.',
            undo_unavailable: 'This action can no longer be undone.',
            ai_unavailable: 'AI explanation unavailable — try again when Ollama is running.',
            cache_failed: 'The explanation could not be saved. Please try again.',
            client_error: 'Gmail could not complete the request. Please try again.',
        };
        return messages[reason] || 'The action failed. Please try again.';
    }

    function readableError(error, fallback) {
        if (error && error.reason && (!error.message || error.message === error.reason)) {
            return messageFor(error.reason);
        }
        return (error && error.message) || fallback || 'The action failed. Please try again.';
    }

    function element(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined) node.textContent = text;
        return node;
    }

    function setButtonBusy(button, busy, busyText) {
        if (!button) return;
        if (busy && !button.dataset.idleText) button.dataset.idleText = button.textContent;
        button.disabled = busy;
        button.setAttribute('aria-busy', String(busy));
        if (busy) {
            button.textContent = busyText || button.dataset.idleText;
        } else if (button.dataset.idleText) {
            button.textContent = button.dataset.idleText;
            delete button.dataset.idleText;
        }
    }

    function requestKey() {
        if (window.crypto && typeof window.crypto.randomUUID === 'function') {
            return window.crypto.randomUUID();
        }
        return Date.now().toString(36) + Math.random().toString(36).slice(2);
    }

    function setStatus(container, text, isError) {
        let status = container.querySelector('[data-action-status]');
        if (!status) {
            status = element('p', 'action-status');
            status.setAttribute('data-action-status', '');
            status.setAttribute('role', 'status');
            status.setAttribute('aria-live', 'polite');
            container.appendChild(status);
        }
        status.setAttribute('aria-atomic', 'true');
        status.textContent = text;
        status.classList.toggle('text-danger', Boolean(isError));
    }

    api.bulkExplain = {
        maxItems: 5,
        cancel: function (body) {
            if (!body) return;
            if (body._revealFrame !== undefined && window.cancelAnimationFrame) {
                window.cancelAnimationFrame(body._revealFrame);
            }
            body._revealFrame = undefined;
            if (body._revealResolve) {
                body._revealResolve();
                body._revealResolve = undefined;
            }
        },
        reveal: function (body, text) {
            this.cancel(body);
            body.textContent = '';
            body.setAttribute('aria-busy', 'true');
            return new Promise(function (resolve) {
                body._revealResolve = resolve;
                const reducedMotion = window.matchMedia &&
                    window.matchMedia('(prefers-reduced-motion: reduce)').matches;
                function finish() {
                    body._revealFrame = undefined;
                    body._revealResolve = undefined;
                    body.setAttribute('aria-busy', 'false');
                    resolve();
                }
                if (reducedMotion || !window.requestAnimationFrame) {
                    body.textContent = text || '';
                    finish();
                    return;
                }
                const tokens = String(text || '').match(/\S+\s*/g) || [String(text || '')];
                let index = 0;
                function frame() {
                    body.textContent += tokens[index++] || '';
                    if (index < tokens.length) {
                        body._revealFrame = window.requestAnimationFrame(frame);
                    } else {
                        finish();
                    }
                }
                body._revealFrame = window.requestAnimationFrame(frame);
            });
        },
        run: async function (emailIds, onProgress, onResult) {
            const ids = Array.from(new Set((emailIds || []).map(String).filter(Boolean)));
            if (ids.length > this.maxItems) {
                return {ok: false, reason: 'too_many'};
            }
            const results = [];
            for (let index = 0; index < ids.length; index += 1) {
                const id = ids[index];
                if (onProgress) onProgress({index: index + 1, total: ids.length, id: id});
                try {
                    const response = await api.post(
                        '/api/summarize_email/' + encodeURIComponent(id), {},
                        {timeout: 200000});
                    if (!response.ok || !response.data.ok || !response.data.summary) {
                        const error = new Error(messageFor(response.data.reason));
                        error.reason = response.data.reason;
                        throw error;
                    }
                    const result = {id: id, ok: true,
                                    summary: response.data.summary,
                                    meta: response.data.meta || {}};
                    results.push(result);
                    if (onResult) onResult(result, index);
                } catch (error) {
                    const result = {id: id, ok: false,
                                    reason: error.reason || 'request_failed',
                                    message: readableError(error)};
                    results.push(result);
                    if (onResult) onResult(result, index);
                }
            }
            return {ok: true, results: results};
        }
    };

    function renderReview(container, review, onConfirm) {
        container.replaceChildren();
        container.hidden = false;
        container.dataset.state = 'ready';
        const itemCount = review.item_count || 1;
        const heading = element('div', 'action-review-heading');
        heading.appendChild(element('strong', 'action-review-title',
            itemCount + ' ' + (itemCount === 1 ? 'item' : 'items') + ' ready for review'));
        heading.appendChild(element('span', 'action-review-flag', 'Consent required'));
        container.appendChild(heading);
        container.appendChild(element('p', 'action-review-copy', review.consequences));

        const targets = element('p', 'action-review-targets');
        targets.textContent = 'Targets: ' + (review.targets || []).join(', ');
        container.appendChild(targets);

        const messages = element('ul', 'action-review-messages');
        (review.messages || []).slice(0, 5).forEach(function (message) {
            const item = element('li');
            item.appendChild(element('span', 'action-review-subject', message.subject));
            item.appendChild(element('span', 'action-review-sender', message.sender));
            messages.appendChild(item);
        });
        if ((review.messages || []).length > 5) {
            messages.appendChild(element('li', 'text-muted',
                'and ' + ((review.messages || []).length - 5) + ' more'));
        }
        container.appendChild(messages);

        let confirmation = null;
        if (review.requires_confirmation) {
            const label = element('label', 'action-confirm-label',
                'Type DELETE to move to Trash and schedule permanent deletion in 24 hours');
            confirmation = element('input', 'form-control');
            confirmation.type = 'text';
            confirmation.autocomplete = 'off';
            confirmation.setAttribute('aria-label', 'Type DELETE to confirm');
            label.appendChild(confirmation);
            container.appendChild(label);
        }

        const footer = element('div', 'action-review-footer');
        const button = element('button', 'btn btn-primary action-confirm-button',
            review.requires_confirmation ? 'Move to Trash' : 'Consent and run');
        button.type = 'button';
        button.addEventListener('click', function () {
            const confirmText = confirmation ? confirmation.value.trim() : '';
            if (confirmation && confirmText !== 'DELETE') {
                setStatus(container, 'Type DELETE exactly to move to Trash and schedule the purge.', true);
                confirmation.focus();
                return;
            }
            onConfirm(confirmText, button);
        });
        footer.appendChild(button);
        container.appendChild(footer);
        setStatus(container, 'Nothing has changed yet.');
        return button;
    }

    function renderBulkReview(container, review, blockScope, onConfirm) {
        container.replaceChildren();
        container.hidden = false;
        container.dataset.state = 'ready';
        const itemCount = review.item_count || 1;
        const emailNoun = itemCount === 1 ? 'email' : 'emails';
        let title;
        if (review.action === 'quarantine') {
            title = 'Move ' + itemCount + ' ' + emailNoun + ' to Spam';
        } else if (review.action === 'block_sender') {
            const scopeNoun = blockScope === 'domains' ? 'domain' : 'sender';
            title = 'Block ' + itemCount + ' ' + scopeNoun + (itemCount === 1 ? '' : 's');
        } else {
            title = 'Move ' + itemCount + ' ' + emailNoun + ' to Trash';
        }
        container.appendChild(element('strong', 'bulk-review-title', title));
        container.appendChild(element('p', 'bulk-review-copy', review.consequences));

        let confirmation = null;
        if (review.requires_confirmation) {
            const label = element('label', 'bulk-review-confirm-label',
                'Type DELETE to confirm');
            confirmation = element('input', 'form-control bulk-review-confirmation');
            confirmation.type = 'text';
            confirmation.autocomplete = 'off';
            confirmation.setAttribute('aria-label', 'Type DELETE to confirm');
            label.appendChild(confirmation);
            container.appendChild(label);
        }

        const footer = element('div', 'bulk-review-footer');
        const status = element('p', 'action-status');
        status.setAttribute('data-action-status', '');
        status.setAttribute('role', 'status');
        status.setAttribute('aria-live', 'polite');
        status.setAttribute('aria-atomic', 'true');
        footer.appendChild(status);
        let confirmLabel = review.action === 'quarantine' ? 'Move to Spam'
            : blockScope === 'domains' ? 'Block domains' : 'Block sender';
        if (review.requires_confirmation) confirmLabel = 'Move to Trash';
        const button = element('button', 'btn btn-primary bulk-review-confirm',
            confirmLabel);
        button.type = 'button';
        button.addEventListener('click', function () {
            const confirmText = confirmation ? confirmation.value.trim() : '';
            if (confirmation && confirmText !== 'DELETE') {
                setStatus(container, 'Type DELETE exactly to move to Trash and schedule the purge.', true);
                confirmation.focus();
                return;
            }
            onConfirm(confirmText, button);
        });
        footer.appendChild(button);
        container.appendChild(footer);
        setStatus(container, 'Nothing has changed yet.');
        return button;
    }

    async function executeReview(review, confirmText, progress, control) {
        const consent = await api.post('/actions/consent', {
            review_token: review.review_token,
            request_key: requestKey(),
            confirm_text: confirmText,
        });
        if (!consent.ok || !consent.data.ok) {
            const error = new Error(messageFor(consent.data.reason));
            error.reason = consent.data.reason;
            throw error;
        }
        const tokens = consent.data.tokens || [];
        let done = 0;
        let failed = 0;
        let uncertain = 0;
        let lastReason = '';
        const outcomes = [];
        for (const token of tokens) {
            if (control && control.shouldStop()) {
                if (control.cancelRemaining) {
                    await control.cancelRemaining(tokens.slice(tokens.indexOf(token)));
                }
                break;
            }
            if (progress) progress(done + failed, tokens.length);
            try {
                const result = await api.post('/actions/execute', {
                    token: token,
                    confirm_text: confirmText,
                });
                if (result.ok && result.data.ok) {
                    done += 1;
                    outcomes.push({
                        ok: true,
                        action: result.data.action || review.action,
                        status: result.data.status || '',
                        audit_id: result.data.audit_id,
                        undo_token: result.data.undo_token || null,
                        cancelable: Boolean(result.data.cancelable),
                    });
                } else {
                    failed += 1;
                    lastReason = result.data.reason || 'action_failed';
                }
            } catch (error) {
                failed += 1;
                lastReason = error.reason || error.message;
                if (!error.reason || error.status >= 500 || error.name === 'AbortError') {
                    uncertain += 1;
                }
                if (error.reason === 'write_access_required') break;
            }
        }
        return {done: done, failed: failed, uncertain: uncertain, reason: lastReason,
                outcomes: outcomes};
    }

    function completionText(result, review) {
        const noun = review.action === 'delete'
            ? 'move(s) to Trash; purge(s) scheduled' : 'action(s) applied';
        let text = result.done + ' ' + noun;
        if (result.failed) {
            text += ', ' + result.failed + ' failed';
            if (result.uncertain) {
                text += ' (' + result.uncertain + ' outcome(s) unknown; check action history before retrying)';
            } else {
                text += ': ' + messageFor(result.reason);
            }
        }
        return text + '.';
    }

    function renderBulkExplainItem(container, result, subject) {
        const details = element('details', 'bulk-ai-item');
        details.dataset.emailId = result.id;
        details.open = true;
        const summary = element('summary', 'bulk-ai-summary');
        summary.appendChild(element('span', 'bulk-ai-subject', subject));
        summary.appendChild(element('span', 'bulk-ai-state',
            result.ok ? 'Ready' : 'Unavailable'));
        details.appendChild(summary);

        const panel = element('div',
            'explanation-panel alert alert-info mb-0 py-2 px-3 border-0');
        panel.dataset.emailId = result.id;
        panel.appendChild(element('span', 'explanation-ai badge me-1', 'AI'));
        const meta = result.meta || {};
        const metaLine = element('div', 'bulk-ai-meta',
            'From: ' + (meta.sender || 'Unknown sender')
            + ' · Domain: ' + (meta.sender_domain || 'unknown')
            + ' · Category: ' + (meta.category || 'unknown')
            + ' · Attachments: ' + Number(meta.attachment_count || 0));
        panel.appendChild(metaLine);
        const body = element('span', 'explanation-body');
        body.setAttribute('aria-live', 'off');
        body.hidden = !result.ok;
        const revealTask = result.ok
            ? api.bulkExplain.reveal(body, result.summary)
            : Promise.resolve();
        panel.appendChild(body);
        const unavailable = element('span', 'explanation-unavailable');
        unavailable.hidden = result.ok;
        const explanationStatus = element('span', 'explanation-status',
            result.ok ? '' : (result.message || 'AI summary unavailable'));
        explanationStatus.setAttribute('role', 'status');
        explanationStatus.setAttribute('aria-live', 'polite');
        explanationStatus.setAttribute('aria-atomic', 'true');
        unavailable.appendChild(explanationStatus);
        if (!result.ok) {
            const retry = element('button', 'explanation-retry', 'Retry');
            retry.type = 'button';
            retry.setAttribute('data-retry-summary', '');
            unavailable.appendChild(retry);
        }
        panel.appendChild(unavailable);
        details.appendChild(panel);
        container.appendChild(details);
        return revealTask;
    }

    function initBulk() {
        document.querySelectorAll('[data-bulk-bar]').forEach(function (bar) {
            const section = bar.closest('.sender-queue');
            const selector = section ? '.sender-select' : '.action-select';
            const scope = section ? section : document;
            const review = bar.querySelector('[data-bulk-review]');
            const state = bar.querySelector('[data-bulk-state]');
            const selectAll = bar.querySelector('[data-bulk-select-all]');
            const writeAccess = bar.dataset.writeAccess === 'true';
            const blockScope = bar.dataset.blockScope || (section ? 'domains' : 'senders');
            const buttons = Array.from(bar.querySelectorAll('[data-bulk-action]'));
            const explainButton = bar.querySelector('[data-bulk-explain]');
            const explainResults = bar.querySelector('[data-bulk-ai-results]');
            const explainStatus = bar.querySelector('[data-bulk-ai-status]');
            const explainProgress = bar.querySelector('[data-bulk-ai-progress]');
            const explainList = bar.querySelector('[data-bulk-ai-list]');
            const undoBox = bar.querySelector('[data-bulk-undo]');
            const progressBox = bar.querySelector('[data-bulk-progress]');
            const progressText = bar.querySelector('[data-bulk-progress-text]');
            const progressFill = bar.querySelector('[data-bulk-progress-fill]');
            const stopButton = bar.querySelector('[data-bulk-stop]');
            let busy = false;
            let actionStates = {};
            let stateSeq = 0;
            let applyStop = false;
            let applyRemaining = [];
            // Ids that just got actioned: their state is kept (and the undo
            // stays in the row) even after they are deselected.
            const recentActionIds = new Set();

            function allBoxes() {
                return Array.from(scope.querySelectorAll(selector));
            }

            function boxes() {
                return allBoxes().filter(function (box) { return box.checked; });
            }

            function emailIds() {
                return Array.from(new Set(boxes().flatMap(function (box) {
                    return box.value.split(',').filter(Boolean);
                })));
            }

            function subjectFor(id) {
                const box = allBoxes().find(function (item) {
                    return item.value.split(',').includes(id);
                });
                return (box && box.dataset.subject) || 'Selected email';
            }

            function selectedCount() {
                return section ? boxes().length : emailIds().length;
            }

            function totalCount() {
                // Actioned emails are disabled until undone - Select all must
                // skip them or it promises rows it cannot select.
                const values = allBoxes()
                    .filter(function (box) { return !box.disabled; })
                    .map(function (box) { return box.value; });
                return section ? values.length : new Set(values).size;
            }

            function syncDuplicates(changed) {
                allBoxes().forEach(function (box) {
                    if (box !== changed && box.value === changed.value) box.checked = changed.checked;
                });
            }

            function updateActionButtons() {
                const count = selectedCount();
                buttons.forEach(function (button) {
                    button.disabled = busy || !writeAccess || count === 0;
                    button.removeAttribute('title');
                    button.setAttribute('aria-busy', String(busy));
                });
                if (explainButton) {
                    explainButton.disabled = busy || count === 0;
                    explainButton.setAttribute('aria-busy', String(busy));
                }
            }

            function refresh() {
                const count = selectedCount();
                const total = totalCount();
                const countLabel = count + (section ? ' domain(s)' : ' email(s)') + ' selected';
                state.textContent = count
                    ? countLabel + (writeAccess ? '' : '; mailbox actions need write access')
                    : (writeAccess
                        ? 'Select ' + (section ? 'domains' : 'emails') + ' to enable actions'
                        : 'Select emails for AI; mailbox actions need write access');
                if (selectAll) {
                    selectAll.checked = total > 0 && count === total;
                    // No tri-state dash: it showed for any partial selection
                    // and read as "select all is broken". Unchecked is enough.
                    selectAll.indeterminate = false;
                    selectAll.disabled = busy || total === 0;
                }
                updateActionButtons();
                if (undoBox) {
                    undoBox.hidden = true;
                    undoBox.replaceChildren();
                }
                queueStateSync();
            }

            // An email that was already actioned must offer its undo, not the
            // same action again. The server reports, per selected email, the
            // newest action's undo state; expired ones get a hint instead.
            function applyActionStates() {
                if (!undoBox) return;
                markActionedRows();
                const entries = Object.keys(actionStates).map(function (id) {
                    return Object.assign({emailId: id}, actionStates[id]);
                });
                const active = entries.filter(function (entry) { return entry.undo_token; });
                const expired = entries.filter(function (entry) { return entry.expired; });
                const selectedDone = emailIds().some(function (id) {
                    const entry = actionStates[id];
                    return entry && (entry.undo_token || entry.expired);
                });
                if (selectedDone) {
                    buttons.forEach(function (button) {
                        button.disabled = true;
                        button.title = 'Already done - use Undo';
                    });
                }
                // A pending review is a snapshot of the old selection: hide it
                // the moment the selection changes so Confirm cannot apply an
                // action to an email the user no longer sees as selected.
                if (review && !review.hidden && !busy && review.dataset.ids
                        && review.dataset.ids !== emailIds().join(',')) {
                    const pendingConfirm = review.querySelector('.bulk-review-confirm');
                    if (pendingConfirm && !pendingConfirm.disabled) {
                        review.hidden = true;
                        review.replaceChildren();
                        review.dataset.ids = '';
                    }
                }
                if (!active.length && !expired.length) {
                    undoBox.hidden = true;
                    undoBox.replaceChildren();
                    updateActionButtons();
                    return;
                }
                undoBox.hidden = false;
                undoBox.replaceChildren();
                const groups = new Map();
                active.forEach(function (entry) {
                    if (!groups.has(entry.action)) groups.set(entry.action, []);
                    groups.get(entry.action).push(entry);
                });
                groups.forEach(function (group, action) {
                    const label = undoLabel(action, group.length);
                    // Filled amber: an enabled undo must not look like the
                    // disabled action buttons next to it.
                    const undo = element('button', 'btn btn-sm btn-warning', label);
                    undo.type = 'button';
                    undo.setAttribute('aria-label', label);
                    undo.addEventListener('click', async function () {
                        undo.disabled = true;
                        const total = group.length;
                        let done = 0;
                        let failed = 0;
                        for (const entry of group) {
                            undo.textContent = 'Undoing ' + Math.min(done + failed + 1, total)
                                + ' of ' + total + '…';
                            try {
                                const result = await api.post('/actions/undo', {token: entry.undo_token});
                                if (!result.ok || !result.data.ok) {
                                    failed += 1;
                                    await reconcileFailedUndo(entry);
                                } else {
                                    done += 1;
                                    delete actionStates[entry.emailId];
                                    recentActionIds.delete(entry.emailId);
                                    clearActionedDom(entry.emailId, entry.undo_token);
                                }
                            } catch (error) {
                                failed += 1;
                                await reconcileFailedUndo(entry);
                            }
                        }
                        if (failed) {
                            undo.disabled = false;
                            undo.textContent = failed + ' failed - retry';
                            applyActionStates();
                        } else {
                            undo.remove();
                        }
                        if (!undoBox.querySelector('button')) undoBox.hidden = true;
                    });
                    undoBox.appendChild(undo);
                });
                if (expired.length) {
                    undoBox.appendChild(element('span',
                        'bulk-action-hint text-muted small align-self-center',
                        expired.length + ' already actioned - the undo window has expired.'));
                }
            }

            // After an action completes the row itself must show it - badge,
            // locked checkbox - without waiting for a page refresh.
            const ROW_BADGES = {
                quarantine: 'In Spam',
                block_sender: 'Sender blocked',
                delete: 'In Trash'
            };

            function markActionedRows() {
                Object.keys(actionStates).forEach(function (id) {
                    const entry = actionStates[id];
                    if (!entry || !entry.undo_token) return;
                    recentActionIds.add(id);
                    const label = ROW_BADGES[entry.action] || entry.action;
                    document.querySelectorAll('.action-select').forEach(function (box) {
                        if (box.value !== id) return;
                        // Locked emails are excluded from the selection: the
                        // undo in the row (and the history) is the only path
                        // until it is reversed.
                        box.checked = false;
                        box.disabled = true;
                        box.title = 'Already actioned - undo it from Recent mailbox actions first';
                        const card = box.closest('.email-card-item');
                        if (card && !card.querySelector('.action-state-badge')) {
                            const holder = card.querySelector('.email-card-subject-row');
                            if (holder) {
                                const badge = element('span', 'badge action-state-badge', label);
                                badge.dataset.action = entry.action;
                                holder.appendChild(badge);
                                if (entry.stale_scan) {
                                    holder.appendChild(element('small', 'd-block text-muted',
                                        'Actioned in an earlier scan - this analysis is newer.'));
                                }
                            }
                        }
                        const row = box.closest('tr.email-row');
                        if (row && !row.querySelector('.action-state-badge')) {
                            const holder = row.querySelector('.email-subject-cell .flex-grow-1');
                            if (holder) {
                                const badge = element('span', 'badge action-state-badge mt-1', label);
                                badge.dataset.action = entry.action;
                                holder.appendChild(badge);
                                if (entry.stale_scan) {
                                    holder.appendChild(element('small', 'd-block text-muted',
                                        'Actioned in an earlier scan - this analysis is newer.'));
                                }
                            }
                        }
                    });
                });
            }

            // A failed undo often means another client already used the token.
            // Re-read the server state so the row does not keep a badge and a
            // retry button that can never succeed.
            async function reconcileFailedUndo(entry) {
                try {
                    const response = await fetch(
                        '/actions/state?email_ids=' + encodeURIComponent(entry.emailId),
                        {headers: api.headers('GET'), credentials: 'same-origin'});
                    const payload = await response.json();
                    const state = (payload.states || {})[entry.emailId];
                    if (!state || !state.undo_token) {
                        delete actionStates[entry.emailId];
                        recentActionIds.delete(entry.emailId);
                        clearActionedDom(entry.emailId, entry.undo_token);
                    }
                } catch (error) {
                    // keep the retry - the failure may be transient
                }
            }

            async function queueStateSync() {
                // Recent actioned ids stay in the lookup even after they are
                // deselected, so their undo button stays in the row.
                const ids = Array.from(new Set(emailIds().concat(Array.from(recentActionIds))));
                const seq = ++stateSeq;
                if (!ids.length) {
                    actionStates = {};
                    return;
                }
                // Hold the action buttons until the state is known, so a fast
                // click cannot repeat an action that is already done.
                buttons.forEach(function (button) {
                    if (!button.disabled) button.disabled = true;
                });
                try {
                    const response = await fetch(
                        '/actions/state?email_ids=' + encodeURIComponent(ids.join(',')),
                        {headers: api.headers('GET'), credentials: 'same-origin'});
                    if (seq !== stateSeq) return;
                    if (!response.ok) throw new Error('state_unavailable');
                    const payload = await response.json();
                    if (seq !== stateSeq) return;
                    actionStates = payload.states || {};
                } catch (error) {
                    if (seq !== stateSeq) return;
                    actionStates = {};
                }
                if (seq === stateSeq) applyActionStates();
            }

            // Progress strip for a running bulk apply (priority slot 1).
            function showProgress(total) {
                if (!progressBox) return;
                progressBox.hidden = false;
                progressText.textContent = 'Starting…';
                progressFill.style.width = '0%';
                progressBox.querySelector('.bulk-progress-bar')
                    .setAttribute('aria-valuenow', '0');
                if (stopButton) {
                    stopButton.hidden = false;
                    stopButton.disabled = false;
                    stopButton.textContent = 'Stop';
                }
                if (total) progressBox.dataset.total = String(total);
            }

            function updateProgress(done, total) {
                if (!progressBox) return;
                progressText.textContent = 'Applying ' + Math.min(done + 1, total)
                    + ' of ' + total + '…';
                const pct = total ? Math.round((done / total) * 100) : 0;
                progressFill.style.width = pct + '%';
                progressBox.querySelector('.bulk-progress-bar')
                    .setAttribute('aria-valuenow', String(pct));
            }

            function hideProgress() {
                if (!progressBox) return;
                progressBox.hidden = true;
                if (stopButton) stopButton.hidden = true;
            }

            if (stopButton) {
                stopButton.addEventListener('click', function () {
                    applyStop = true;
                    stopButton.disabled = true;
                    stopButton.textContent = 'Stopping…';
                });
            }

            async function explainSelected(trigger) {
                const ids = emailIds();
                if (!ids.length || busy) return;
                if (ids.length > api.bulkExplain.maxItems) {
                    explainResults.hidden = false;
                    explainStatus.textContent = 'Select no more than 5 emails for one AI summary batch.';
                    explainStatus.classList.add('text-danger');
                    return;
                }
                busy = true;
                setButtonBusy(trigger, true, 'Summarizing…');
                refresh();
                explainResults.hidden = false;
                explainList.querySelectorAll('.explanation-body').forEach(function (body) {
                    api.bulkExplain.cancel(body);
                });
                explainList.replaceChildren();
                explainList.dataset.batchSize = String(ids.length);
                explainStatus.classList.remove('text-danger');
                explainStatus.textContent = 'Summarizing 1 of ' + ids.length + '…';
                explainProgress.hidden = false;
                explainProgress.max = ids.length;
                explainProgress.value = 0;
                const revealTasks = [];
                try {
                    const outcome = await api.bulkExplain.run(ids, function (progress) {
                        explainStatus.textContent = 'Summarizing ' + progress.index + ' of ' + progress.total + '…';
                        explainProgress.value = progress.index - 1;
                    }, function (result) {
                        const task = renderBulkExplainItem(
                            explainList, result, subjectFor(result.id));
                        revealTasks.push(task.then(async function () {
                            if (ids.length > 1) {
                                await new Promise(function (resolve) {
                                    setTimeout(resolve, 1000);
                                });
                                const item = Array.from(explainList.querySelectorAll('.bulk-ai-item'))
                                    .find(function (entry) { return entry.dataset.emailId === result.id; });
                                if (item) item.open = false;
                            }
                        }));
                    });
                    await Promise.all(revealTasks);
                    explainProgress.value = outcome.results.length;
                    const ready = outcome.results.filter(function (result) { return result.ok; }).length;
                    const failed = outcome.results.length - ready;
                    explainStatus.textContent = failed
                        ? ready + ' of ' + outcome.results.length + ' summaries ready; ' + failed
                            + (failed === 1 ? ' needs Retry.' : ' need Retry.')
                        : ready + ' summar' + (ready === 1 ? 'y' : 'ies') + ' ready.';
                    explainStatus.classList.toggle('text-danger', failed > 0);
                    const items = Array.from(explainList.querySelectorAll('.bulk-ai-item'));
                    if (ids.length > 1 && items[0]) {
                        await new Promise(function (resolve) {
                            setTimeout(resolve, 1000);
                        });
                        items[0].open = true;
                    }
                } finally {
                    busy = false;
                    explainProgress.hidden = true;
                    setButtonBusy(trigger, false);
                    refresh();
                }
            }

            async function openReview(action, trigger) {
                const ids = emailIds();
                if (!ids.length || busy) return;
                if (ids.length > 100) {
                    review.hidden = false;
                    review.textContent = 'Select no more than 100 emails for one review.';
                    return;
                }
                busy = true;
                setButtonBusy(trigger, true, 'Loading review…');
                refresh();
                review.hidden = false;
                // What this review was built from; a later selection change
                // invalidates the Confirm button (see applyActionStates).
                review.dataset.ids = ids.join(',');
                review.dataset.state = 'loading';
                review.replaceChildren(element('p', 'mb-0', 'Loading review…'));
                try {
                    const result = await api.post('/actions/review', {
                        email_ids: ids,
                        action: action,
                        block_scope: blockScope,
                    });
                    if (!result.ok || !result.data.ok) {
                        const error = new Error(messageFor(result.data.reason));
                        error.reason = result.data.reason;
                        throw error;
                    }
                    const snapshot = result.data.review;
                    renderBulkReview(review, snapshot, blockScope, async function (confirmText, button) {
                        setButtonBusy(button, true, 'Applying…');
                        setStatus(review, 'Applying the reviewed action…');
                        applyStop = false;
                        const total = (snapshot.items || []).length;
                        showProgress(total);
                        try {
                            const summary = await executeReview(snapshot, confirmText,
                                function (done, count) {
                                    updateProgress(done, count);
                                    setStatus(review, 'Processed ' + done + ' of ' + count + '…');
                                },
                                {shouldStop: function () { return applyStop; },
                                 cancelRemaining: async function (tokens) {
                                     try {
                                         await api.post('/actions/cancel_pending', {tokens: tokens});
                                     } catch (error) {
                                         // the audit page still shows what ran
                                     }
                                 }});
                            hideProgress();
                            const text = completionText(summary, snapshot)
                                + (applyStop ? ' Stopped - remaining actions canceled.' : '');
                            setStatus(review, text, Boolean(summary.failed));
                            await refreshActionHistory({open: true});
                            // Show the undo for the just-applied action in place,
                            // without waiting for a page reload.
                            queueStateSync();
                            setButtonBusy(button, false);
                            button.textContent = summary.failed
                                ? 'Reload to review again' : 'Completed';
                            button.disabled = true;
                        } catch (error) {
                            hideProgress();
                            setStatus(review, readableError(error), true);
                            setButtonBusy(button, false);
                            button.textContent = 'Reload to review again';
                            button.disabled = true;
                        }
                    });
                } catch (error) {
                    review.dataset.state = 'error';
                    review.replaceChildren(element('p', 'text-danger mb-0', readableError(error)));
                } finally {
                    busy = false;
                    setButtonBusy(trigger, false);
                    refresh();
                }
            }

            if (selectAll) {
                selectAll.addEventListener('change', function () {
                    allBoxes().forEach(function (box) {
                        if (!box.disabled) box.checked = selectAll.checked;
                    });
                    refresh();
                });
            }
            document.addEventListener('change', function (event) {
                if (scope.contains(event.target) && event.target.matches(selector)) {
                    syncDuplicates(event.target);
                    refresh();
                }
            });
            buttons.forEach(function (button) {
                button.addEventListener('click', function () {
                    openReview(button.dataset.bulkAction, button);
                });
            });
            if (explainButton) {
                explainButton.addEventListener('click', function () {
                    explainSelected(explainButton);
                });
            }
            bar._refreshBulkSelection = refresh;
            refresh();
        });
        document.addEventListener('spamprotection:fragmentloaded', function () {
            document.querySelectorAll('[data-bulk-bar]').forEach(function (bar) {
                if (bar._refreshBulkSelection) bar._refreshBulkSelection();
            });
        });
    }

    function initExplanation() {
        document.addEventListener('click', async function (event) {
            const button = event.target.closest('[data-retry-explanation]');
            if (!button) return;
            const panel = button.closest('.explanation-panel');
            const emailId = panel && panel.dataset.emailId;
            if (!emailId) return;
            setButtonBusy(button, true, 'Retrying…');
            const status = panel.querySelector('.explanation-status');
            try {
                const result = await api.post('/api/regenerate_explanation/' + encodeURIComponent(emailId), {},
                    {timeout: 200000});
                if (!result.ok || !result.data.ok || !result.data.explanation) {
                    throw new Error(messageFor(result.data.reason));
                }
                const body = panel.querySelector('.explanation-body');
                if (panel.closest('.bulk-ai-item')) {
                    api.bulkExplain.reveal(body, result.data.explanation);
                } else {
                    body.textContent = result.data.explanation;
                }
                body.hidden = false;
                panel.querySelector('.explanation-unavailable').hidden = true;
                status.textContent = '';
                setButtonBusy(button, false);
            } catch (error) {
                status.textContent = readableError(error,
                    'AI explanation unavailable — try again when Ollama is running');
                setButtonBusy(button, false);
            }
        });
    }

    function initSummaryRetry() {
        document.addEventListener('click', async function (event) {
            const button = event.target.closest('[data-retry-summary]');
            if (!button) return;
            const panel = button.closest('.explanation-panel');
            const emailId = panel && panel.dataset.emailId;
            if (!emailId) return;
            setButtonBusy(button, true, 'Retrying…');
            const status = panel.querySelector('.explanation-status');
            try {
                const result = await api.post(
                    '/api/summarize_email/' + encodeURIComponent(emailId), {},
                    {timeout: 200000});
                if (!result.ok || !result.data.ok || !result.data.summary) {
                    throw new Error(messageFor(result.data.reason));
                }
                const body = panel.querySelector('.explanation-body');
                const reveal = api.bulkExplain.reveal(body, result.data.summary);
                body.hidden = false;
                panel.querySelector('.explanation-unavailable').hidden = true;
                status.textContent = '';
                await reveal;
                const item = panel.closest('.bulk-ai-item');
                const list = item && item.parentElement;
                if (item && list && Number(list.dataset.batchSize) > 1) {
                    await new Promise(function (resolve) {
                        setTimeout(resolve, 1000);
                    });
                    item.open = false;
                }
                setButtonBusy(button, false);
            } catch (error) {
                status.textContent = readableError(error,
                    'AI summary unavailable — try again when Ollama is running');
                setButtonBusy(button, false);
            }
        });
    }

    const ACTION_LABELS = {
        label: 'Move to Spam', quarantine: 'Move to Spam',
        block_sender: 'Block sender', delete: 'Delete (24h)'
    };

    // What the undo actually reverses, shown instead of the action itself.
    function undoLabel(action, count) {
        const n = Math.max(1, count || 1);
        const plural = (one, many) => n === 1 ? one : many;
        if (action === 'quarantine') {
            return 'Move ' + n + ' ' + plural('email', 'emails') + ' from Spam to Inbox';
        }
        if (action === 'block_sender') {
            return 'Unblock ' + n + ' ' + plural('sender', 'senders');
        }
        if (action === 'delete') {
            return 'Undelete ' + n + ' ' + plural('email', 'emails');
        }
        return 'Undo ' + n;
    }

    function actionSubjectMap() {
        const map = new Map();
        document.querySelectorAll('.action-select[data-subject]').forEach(function (box) {
            const subject = box.dataset.subject || 'Selected email';
            String(box.value || '').split(',').filter(Boolean).forEach(function (id) {
                if (!map.has(id)) map.set(id, subject);
            });
        });
        return map;
    }

    // What the undo actually reverses, spelled out on the history button.
    const HISTORY_UNDO_LABELS = {
        quarantine: 'Move from Spam to Inbox',
        block_sender: 'Unblock sender',
        delete: 'Undelete'
    };

    // Shared DOM cleanup after an undo succeeds: unbadge the email, unlock its
    // checkbox and drop the history row - no page reload.
    function clearActionedDom(id, token) {
        if (id) {
            document.querySelectorAll('.action-select').forEach(function (box) {
                if (box.value !== id) return;
                box.disabled = false;
                box.removeAttribute('aria-disabled');
                box.removeAttribute('title');
            });
            document.querySelectorAll('.action-state-badge').forEach(function (badge) {
                const holder = badge.closest('.email-card-item, tr.email-row');
                const box = holder ? holder.querySelector('input.action-select') : null;
                if (box && box.value === id) {
                    const note = badge.parentElement.querySelector('small.text-muted');
                    if (note) note.remove();
                    badge.remove();
                }
            });
        }
        document.querySelectorAll('.action-history-row').forEach(function (row) {
            const button = row.querySelector('[data-undo-token]');
            if (button && button.dataset.undoToken === token) row.remove();
        });
        const details = document.getElementById('actionHistory');
        const count = document.getElementById('actionHistoryCount');
        const remaining = document.querySelectorAll('.action-history-row').length;
        if (count) {
            count.textContent = String(remaining);
            count.hidden = remaining === 0;
        }
        if (details && remaining === 0) details.hidden = true;
    }

    function actionRelativeTime(value) {
        if (!value) return '';
        // Server timestamps are naive UTC ("2026-12-19T15:17:00"); JS would
        // parse those as local time and overstate the age by the whole
        // timezone offset (a just-run action showed "5h ago" in IST).
        const hasZone = /[zZ]$|[+-]\d\d:?\d\d$/.test(value);
        const then = new Date(hasZone ? value : value + 'Z');
        if (Number.isNaN(then.getTime())) return '';
        const seconds = Math.max(0, Math.floor((Date.now() - then.getTime()) / 1000));
        if (seconds < 60) return 'just now';
        const minutes = Math.floor(seconds / 60);
        if (minutes < 60) return minutes + 'm ago';
        const hours = Math.floor(minutes / 60);
        if (hours < 24) return hours + 'h ago';
        return Math.floor(hours / 24) + 'd ago';
    }

    async function refreshActionHistory(options) {
        const details = document.getElementById('actionHistory');
        const body = document.getElementById('actionHistoryBody');
        const count = document.getElementById('actionHistoryCount');
        if (!details || !body) return;
        try {
            const response = await fetch('/actions/audit', {
                headers: api.headers('GET'),
                credentials: 'same-origin'
            });
            if (!response.ok) throw new Error('history_unavailable');
            const payload = await response.json();
            const rows = (payload.rows || []).filter(function (row) {
                return row.undo_token || row.cancelable;
            });
            details.hidden = rows.length === 0;
            if (count) {
                count.hidden = rows.length === 0;
                count.textContent = String(Math.min(rows.length, 20));
            }
            body.replaceChildren();
            if (!rows.length) return;
            const subjects = actionSubjectMap();
            rows.slice(0, 20).forEach(function (row) {
                const line = element('div', 'action-history-row');
                const main = element('div', 'action-history-main');
                main.appendChild(element('span', 'action-history-name',
                    ACTION_LABELS[row.action] || row.action || 'Action'));
                main.appendChild(element('span', 'action-history-meta', row.status || ''));
                main.appendChild(element('span', 'action-history-meta',
                    row.subject || subjects.get(row.email_id) || row.email_id || row.target || ''));
                const time = actionRelativeTime(
                    row.executed_at || row.created_at || row.scheduled_for);
                if (time) main.appendChild(element('span', 'action-history-meta', time));
                line.appendChild(main);

                const controls = element('div', 'action-history-controls');
                if (row.undo_token) {
                    const undoLabel = HISTORY_UNDO_LABELS[row.action] || 'Undo';
                    const undo = element('button', 'action-history-btn', undoLabel);
                    undo.type = 'button';
                    undo.title = 'Reverses this action now: restores the message or removes the filter.';
                    undo.dataset.undoToken = row.undo_token;
                    undo.dataset.emailId = row.email_id || '';
                    undo.dataset.kind = 'undo';
                    undo.setAttribute('aria-label',
                        undoLabel + ' for action ' + (row.audit_id || ''));
                    controls.appendChild(undo);
                }
                if (row.cancelable) {
                    // "Cancel" read as "cancel the delete", but it only stops
                    // the 24h purge - the message stays in Trash and Undo is
                    // still the way to bring it back.
                    const cancel = element('button', 'action-history-btn',
                        'Stop purge');
                    cancel.type = 'button';
                    cancel.title = 'Stops the permanent deletion. The message stays in Trash; use Undo to restore it.';
                    cancel.dataset.cancelAudit = row.audit_id;
                    cancel.dataset.kind = 'cancel';
                    cancel.setAttribute('aria-label',
                        'Stop the scheduled permanent deletion ' + (row.audit_id || ''));
                    controls.appendChild(cancel);
                }
                line.appendChild(controls);
                body.appendChild(line);
            });
            if (options && options.open) details.open = true;
        } catch (error) {
            details.hidden = false;
            body.textContent = 'Action history is unavailable right now.';
        }
    }

    function initSingle() {
        document.addEventListener('click', async function (event) {
            const reconnect = event.target.closest('[data-action="reconnect"]');
            if (reconnect) {
                window.location.assign('/auth/google?prompt=consent');
                return;
            }

                const undo = event.target.closest('[data-undo-token]');
            if (undo) {
                setButtonBusy(undo, true, 'Undoing…');
                try {
                    const result = await api.post('/actions/undo', {token: undo.dataset.undoToken});
                    if (!result.ok || !result.data.ok) throw new Error(messageFor(result.data.reason));
                    clearActionedDom(undo.dataset.emailId, undo.dataset.undoToken);
                } catch (error) {
                    setButtonBusy(undo, false);
                    const panel = undo.closest('.action-panel');
                    if (panel) setStatus(panel, readableError(error), true);
                }
                return;
            }

            const cancel = event.target.closest('[data-cancel-audit]');
            if (cancel) {
                setButtonBusy(cancel, true, 'Cancelling…');
                try {
                    const result = await api.post('/actions/cancel', {
                        audit_id: Number(cancel.dataset.cancelAudit),
                    });
                    if (!result.ok || !result.data.ok) throw new Error(messageFor(result.data.reason));
                    await refreshActionHistory({open: true});
                } catch (error) {
                    setButtonBusy(cancel, false);
                    const panel = cancel.closest('.action-panel');
                    if (panel) setStatus(panel, readableError(error), true);
                }
                return;
            }

            const button = event.target.closest('.action-panel [data-action]');
            if (!button || button.dataset.action === 'reconnect' || button.disabled) return;
            const panel = button.closest('.action-panel');
            const review = panel.querySelector('[data-review]');
            const emailId = panel.dataset.emailId;
            setButtonBusy(button, true, 'Loading review…');
            review.hidden = false;
            review.dataset.state = 'loading';
            review.replaceChildren(element('p', 'mb-0', 'Loading review…'));
            try {
                const result = await api.post('/actions/review', {
                    email_ids: [emailId],
                    action: button.dataset.action,
                    block_scope: 'senders',
                });
                if (!result.ok || !result.data.ok) {
                    const error = new Error(messageFor(result.data.reason));
                    error.reason = result.data.reason;
                    throw error;
                }
                const snapshot = result.data.review;
                renderReview(review, snapshot, async function (confirmText, confirmButton) {
                    setButtonBusy(confirmButton, true, 'Applying…');
                    setStatus(review, 'Applying the reviewed action…');
                    try {
                        const summary = await executeReview(snapshot, confirmText);
                        setStatus(review, completionText(summary, snapshot), Boolean(summary.failed));
                        if (!summary.failed) {
                            window.setTimeout(function () { window.location.reload(); }, 700);
                        } else {
                            setButtonBusy(confirmButton, false);
                            confirmButton.textContent = 'Reload to review again';
                            confirmButton.disabled = true;
                        }
                    } catch (error) {
                        setStatus(review, readableError(error), true);
                        setButtonBusy(confirmButton, false);
                        confirmButton.textContent = 'Reload to review again';
                        confirmButton.disabled = true;
                    }
                });
            } catch (error) {
                review.dataset.state = 'error';
                review.replaceChildren(element('p', 'text-danger mb-0', readableError(error)));
            } finally {
                setButtonBusy(button, false);
            }
        });
    }

    document.addEventListener('DOMContentLoaded', function () {
        initBulk();
        initExplanation();
        initSummaryRetry();
        initSingle();
        refreshActionHistory();
    });
})();

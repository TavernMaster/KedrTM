'use strict';
'require baseclass';

const active = new Set();
let dialog, title, status, progress, actions, renderedActions, notice;

function render() {
    const operations = Array.from(active).reverse()
        .filter(item => !item.inline || item.actions || item.finished);
    const current = operations.find(item => !item.finished) ?? operations[0];
    if (!current || current.finished) {
        if (dialog?.open) dialog.close();
        if (current && !notice) {
            notice = E('div', {class: 'kedrtm-operation kedrtm-operation-finished', role: 'status'});
            document.body.appendChild(notice);
        }
        if (notice) {
            notice.hidden = !current;
            notice.textContent = current?.status ?? '';
        }
        if (renderedActions) {
            renderedActions = undefined;
            actions.replaceChildren();
            actions.hidden = true;
            progress.hidden = false;
        }
        return;
    }
    if (!dialog) {
        title = E('h2', {id: 'kedrtm-operation-title'});
        status = E('p', {id: 'kedrtm-operation-status', role: 'status'});
        progress = E('progress', {'aria-labelledby': 'kedrtm-operation-title'});
        actions = E('div', {class: 'kedrtm-operation-actions', hidden: true});
        dialog = E('dialog', {class: 'kedrtm-operation', closedby: 'none', 'aria-labelledby': title.id,
            'aria-describedby': status.id}, [title, status, progress, actions]);
        dialog.addEventListener('keydown', event => {
            if (event.key === 'Escape') event.preventDefault();
        });
        dialog.addEventListener('cancel', event => event.preventDefault());
        document.body.appendChild(dialog);
    }
    if (notice) notice.hidden = true;
    if (title.textContent !== current.title) title.textContent = current.title;
    if (status.textContent !== current.status) status.textContent = current.status;
    if (renderedActions !== current.actions) {
        renderedActions = current.actions;
        actions.replaceChildren(...(current.actions || []));
        actions.hidden = !current.actions;
        progress.hidden = Boolean(current.actions);
        if (current.actions && dialog.open) actions.firstElementChild.focus();
    }
    if (current.max > 0) {
        progress.max = current.max;
        progress.value = current.value;
    } else {
        progress.removeAttribute('value');
    }
    if (!dialog.open) dialog.showModal();
}

function begin(title, status = _('Пожалуйста, подождите…'), inline) {
    const current = {title, status, inline};
    function repaint() {
        if (inline) {
            const waiting = active.has(current) && !current.finished && !current.actions;
            if (waiting && inline.status.textContent !== current.status) inline.status.textContent = current.status;
            if (inline.node.hidden !== !waiting) {
                inline.node.hidden = !waiting;
                inline.onVisibility?.(waiting);
            }
        }
        render();
    }
    active.add(current);
    repaint();
    let finishTimer;
    function end() {
        clearTimeout(finishTimer);
        if (active.delete(current)) repaint();
    }
    return {
        update(status, value, max) {
            if (!active.has(current)) return;
            Object.assign(current, {status, value, max, actions: undefined});
            repaint();
        },
        finish(status) {
            if (!active.has(current)) return;
            Object.assign(current, {status, finished: true});
            repaint();
            clearTimeout(finishTimer);
            finishTimer = setTimeout(end, 1400);
        },
        choose(status, labels) {
            if (!active.has(current)) return Promise.resolve(null);
            return new Promise(resolve => {
                current.actions = labels.map((label, index) => E('button', {
                    class: 'btn', type: 'button', click: () => resolve(index)
                }, label));
                current.status = status;
                repaint();
            });
        },
        end
    };
}

return baseclass.extend({
    begin,
    async run(title, work) {
        const operation = begin(title);
        try {
            return await work(operation);
        } finally {
            operation.end();
        }
    }
});

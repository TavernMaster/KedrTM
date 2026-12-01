'use strict';
'require baseclass';

const active = new Set();
let dialog, title, status, progress, actions, renderedActions, timer;

function render() {
    clearTimeout(timer);
    const current = Array.from(active).pop();
    if (!current) {
        dialog?.close();
        if (renderedActions) {
            renderedActions = undefined;
            actions.replaceChildren();
            actions.hidden = true;
            progress.hidden = false;
        }
        return;
    }
    if (!dialog?.open && Date.now() < current.showAt) {
        timer = setTimeout(render, current.showAt - Date.now());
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
        document.body.append(dialog);
    }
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

function begin(title, status = _('Пожалуйста, подождите…')) {
    const current = {title, status, showAt: Date.now() + 200};
    active.add(current);
    render();
    let finishTimer;
    function end() {
        clearTimeout(finishTimer);
        if (active.delete(current)) render();
    }
    return {
        update(status, value, max) {
            if (!active.has(current)) return;
            Object.assign(current, {status, value, max, actions: undefined});
            render();
        },
        finish(status) {
            if (!active.has(current)) return;
            Object.assign(current, {status, value: 1, max: 1, actions: undefined, showAt: 0});
            render();
            clearTimeout(finishTimer);
            finishTimer = setTimeout(end, 1400);
        },
        choose(status, labels) {
            if (!active.has(current)) return Promise.resolve(null);
            return new Promise(resolve => {
                current.actions = labels.map((label, index) => E('button', {
                    class: 'btn', type: 'button', click: () => resolve(index)
                }, label));
                Object.assign(current, {status, showAt: 0});
                render();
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

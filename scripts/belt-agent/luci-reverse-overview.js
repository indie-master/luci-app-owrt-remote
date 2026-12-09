'use strict';
'require view';
'require fs';

// Follow the selected LuCI page language without installing another runtime package.
function localized(text, russian) {
	const lang = typeof document === 'undefined' ? '' : document.documentElement.lang;
	return /^ru(?:[-_]|$)/i.test(lang || '') ? russian : text;
}

const unavailable = localized(_('Not available'), 'Недоступно');

function statusLabel(state) {
	switch (state) {
		case 'running': return localized(_('Running'), 'Работает');
		case 'stopped': return localized(_('Stopped'), 'Остановлен');
		default: return localized(_('Not confirmed'), 'Не подтверждено');
	}
}

function heartbeatLabel(state) {
	switch (state) {
		case 'unconfigured': return localized(_('HUB address is not configured'), 'Адрес HUB не настроен');
		case 'acknowledged': return localized(_('Accepted by HUB'), 'Принят HUB');
		case 'stale': return localized(_('Outdated'), 'Данные устарели');
		case 'authorization': return localized(_('HUB rejected the router credentials'), 'HUB отклонил учётные данные');
		case 'network': return localized(_('Last heartbeat could not reach HUB'), 'Последний heartbeat не достиг HUB');
		case 'tls': return localized(_('Last heartbeat failed the TLS check'), 'Ошибка проверки TLS');
		case 'failed': return localized(_('Last heartbeat failed'), 'Последний heartbeat завершился ошибкой');
		default: return localized(_('No confirmed heartbeat yet'), 'Подтверждённого heartbeat пока нет');
	}
}

return view.extend({
	load: function() {
		return fs.read('/etc/owrt-remote/web.key').catch(() => '').then(key => {
			key = (key || '').trim();
			if (!key) return {};
			const prefix = location.pathname.replace(/\/cgi-bin\/luci(?:\/.*)?$/, '');
			const endpoint = (prefix === location.pathname ? '' : prefix) + '/cgi-bin/owrt-remote';
			const url = endpoint + '?key=' + encodeURIComponent(key);
			return fetch(endpoint, {
				method: 'POST', body: new URLSearchParams({action: 'overview', key}),
				cache: 'no-store', credentials: 'same-origin', referrerPolicy: 'no-referrer'
			})
				.then(response => response.ok ? response.json() : null)
				.then(status => ({url, status: status?.ok ? status : null}))
				.catch(() => ({url}));
		});
	},

	render: function(data) {
		const rows = data.status;
		const description = (label, text) => E('div', {'class':'tr'}, [
			E('div', {'class':'td', 'style':'white-space:normal;overflow-wrap:anywhere'}, label),
			E('div', {'class':'td', 'style':'white-space:normal;overflow-wrap:anywhere'}, text || unavailable)
		]);
		const card = (label, value, state, time) => E('div', {
			'style':'border:1px solid rgba(128,128,128,.35);border-radius:4px;padding:.8em;min-width:0;overflow-wrap:anywhere'
		}, [
			E('div', {'style':'margin-bottom:.4em'}, label),
			E('strong', {'class':state === 'good' ? 'label success' : 'label', 'style':state === 'bad'
				? 'background-color:var(--error-color-high,#b3261e);color:var(--on-error-color,#fff)'
				: state === 'good' ? '' : 'background-color:#666;color:#fff'}, value),
			time ? E('div', {'style':'margin-top:.4em'}, time) : null
		].filter(Boolean));
		const serviceTone = state => state === 'running' ? 'good' : state === 'stopped' ? 'bad' : '';
		const reverseCard = (label, state) => {
			const time = rows.reverse_checked_at || localized(_('No check yet'), 'Проверок пока нет');
			if (state === 'available') return card(label, localized(_('Available'), 'Доступен'), 'good', time);
			if (state === 'failed') return card(label, localized(_('Check failed'), 'Ошибка проверки'), 'bad', time);
			return card(label, localized(_('Unknown or outdated'), 'Неизвестно или данные устарели'), '', time);
		};
		const section = (heading, content) => E('div', {'class':'cbi-section'}, [
			E('h3', {}, heading), content
		]);
		const overview = rows ? E('div', {
			'class':'ro-status-grid'
		}, [
			card(localized(_('Agent service'), 'Служба агента'), statusLabel(rows.agent), serviceTone(rows.agent)),
			card('Xray', statusLabel(rows.xray), serviceTone(rows.xray)),
			card(_('Heartbeat'), rows.hub === 'acknowledged' && rows.heartbeat_at
				? rows.heartbeat_at : heartbeatLabel(rows.hub),
				rows.hub === 'acknowledged' ? 'good' : rows.hub === 'unknown' ? '' : 'bad',
				rows.hub !== 'acknowledged' && rows.heartbeat_at ? rows.heartbeat_at : null),
			reverseCard(localized(_('LuCI reverse channel'), 'Обратный канал LuCI'), rows.reverse_luci),
			reverseCard(localized(_('SSH reverse channel'), 'Обратный канал SSH'), rows.reverse_ssh)
		]) : E('p', {'class':'alert-message warning'}, data.url
			? localized(_('Could not read the agent status. Open the local agent panel for details.'),
				'Не удалось прочитать состояние агента. Подробности доступны в локальной панели.')
			: localized(_('Local access key is missing. Use the router installation wizard in HUB to complete setup.'),
				'Локальный ключ доступа отсутствует. Завершите настройку в мастере установки HUB.'));
		return E('div', {'class':'cbi-map'}, [
			E('style', {}, '.ro-status-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,13rem),1fr));gap:.75em}@media(min-width:1200px){.ro-status-grid{grid-template-columns:repeat(5,minmax(0,1fr))}}'),
			E('h2', {}, 'Router Orchestrator'),
			section(localized(_('Status'), 'Состояние'), overview),
			rows ? section(localized(_('Versions'), 'Версии'), E('div', {'class':'table'}, [
				description(localized(_('Product version'), 'Версия продукта'), rows.product),
				description(localized(_('Installed agent version'), 'Версия агента'), rows.agent_version),
				description(localized(_('Installed build sequence'), 'Подписанная сборка'), rows.sequence),
				description(localized(_('Xray version'), 'Версия Xray'), rows.xray_version),
				description(localized(_('Verified update sequence'), 'Проверенный каталог'),
					({
						current: localized(_('Latest version installed'), 'Установлена последняя версия'),
						available: localized(_('Update available'), 'Доступно обновление') + ' · ' + rows.available_sequence,
						failed: localized(_('Catalog check failed'), 'Ошибка проверки каталога'),
						local_newer: localized(_('Installed build is newer'), 'Установленная сборка новее каталога')
					})[rows.update_status] || localized(_('Catalog not checked'), 'Каталог ещё не проверен'))
			])) : null,
			data.url ? section(localized(_('Management'), 'Управление'), E('p', {}, E('a', {
				'class':'btn cbi-button cbi-button-apply', 'href':data.url, 'rel':'noreferrer'
			}, localized(_('Open agent panel and check for updates'), 'Открыть панель агента и проверить обновления')))) : null,
			E('p', {}, localized(_('Install using the router wizard in HUB. Update the agent using Fleet Updater. Xray is managed separately.'),
				'Установка через мастер HUB, обновление агента через Fleet Updater. Xray управляется отдельно.')),
			E('details', {'class':'cbi-section'}, [
				E('summary', {}, localized(_('About'), 'О программе')),
				rows ? E('p', {}, [localized(_('Upstream version'), 'Версия исходного проекта'), ': ', rows.upstream || unavailable]) : null,
				E('p', {}, E('a', {'href':'https://github.com/kzolotarev95/luci-app-owrt-remote', 'rel':'noreferrer'},
					'Upstream · luci-app-owrt-remote'))
			].filter(Boolean))
		].filter(Boolean));
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});

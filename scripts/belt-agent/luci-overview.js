'use strict';
'require view';
'require fs';

const unavailable = _('Not available');

function statusLabel(state) {
	switch (state) {
		case 'running': return _('Running');
		case 'stopped': return _('Stopped');
		default: return _('Not confirmed');
	}
}

function heartbeatLabel(state) {
	switch (state) {
		case 'unconfigured': return _('HUB address is not configured');
		case 'acknowledged': return _('Last heartbeat accepted by HUB');
		case 'authorization': return _('HUB rejected the router credentials');
		case 'network': return _('Last heartbeat could not reach HUB');
		case 'tls': return _('Last heartbeat failed the TLS check');
		case 'failed': return _('Last heartbeat failed');
		default: return _('No confirmed heartbeat yet');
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
		const overview = rows ? E('div', {'class':'table'}, [
			description(_('Agent service'), statusLabel(rows.agent)),
			description('Xray', statusLabel(rows.xray)),
			description(_('Heartbeat'), heartbeatLabel(rows.hub)),
			description(_('LuCI and SSH reverse channels'), _('Check in HUB'))
		]) : E('p', {'class':'alert-message warning'}, data.url
			? _('Could not read the agent status. Open the local agent panel for details.')
			: _('Local access key is missing. Use the router installation wizard in HUB to complete setup.'));
		return E('div', {'class':'cbi-map'}, [
			E('h2', {}, 'Router Orchestrator'),
			E('div', {'class':'cbi-section'}, overview),
			rows ? E('div', {'class':'cbi-section'}, E('div', {'class':'table'}, [
				description(_('Product version'), rows.product),
				description(_('Installed agent version'), rows.agent_version),
				description(_('Installed build sequence'), rows.sequence),
				description(_('Verified update sequence'), rows.available_sequence),
				description(_('Upstream version'), rows.upstream),
				description(_('Xray version'), rows.xray_version)
			])) : null,
			data.url ? E('p', {}, E('a', {'class':'btn cbi-button cbi-button-apply', 'href':data.url, 'rel':'noreferrer'},
				_('Open agent panel and check for updates'))) : null,
			E('p', {}, _('Install using the router wizard in HUB. Update the agent using Fleet Updater. Xray is managed separately.')),
			E('p', {}, E('a', {'href':'https://github.com/kzolotarev95/luci-app-owrt-remote', 'rel':'noreferrer'},
				'Upstream · luci-app-owrt-remote'))
		].filter(Boolean));
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});

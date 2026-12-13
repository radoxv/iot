Module {
	name: 'iot'
	description: 'Explicit-policy V IoT and fleet library: authenticated device identity/profile/status, tenant-isolated registry, zero-secret-leak provisioning, causal desired/reported digital twin, SUIT-aligned firmware lifecycle, rate-limited fleet rollouts, bounded edge gateway, crash-recoverable offline spool, privacy-aware health diagnostics, LwM2M management adapter, and robotics fleet operational interoperability'
	version: '0.1.1'
	license: 'MIT'
	author: 'Lukasz Radkiewicz'
	repo_url: 'https://github.com/radoxv/iot'
	repo_branch: 'main'
	dependencies: [
		'https://github.com/radoxv/base',
		'https://github.com/radoxv/memory',
		'https://github.com/radoxv/codec',
		'https://github.com/radoxv/storage',
		'https://github.com/radoxv/flow',
		'https://github.com/radoxv/observations',
		'https://github.com/radoxv/observe',
		'https://github.com/radoxv/state',
		'https://github.com/radoxv/inspect',
		'https://github.com/radoxv/security',
		'https://github.com/radoxv/syncdata',
		'https://github.com/radoxv/wire',
	]
}

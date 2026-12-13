import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:theme/theme.dart';

import '../shield/shield_platform.dart';
import '../shield/shield_store.dart';
import '../widgets/app_icon.dart';
import 'apps_screen.dart';

/// Domains and IP/CIDR addresses you always block or always allow, plus per-app rules.
class RulesScreen extends StatefulWidget {
  const RulesScreen({super.key, required this.store});

  final ShieldStore store;

  @override
  State<RulesScreen> createState() => _RulesScreenState();
}

class _RulesScreenState extends State<RulesScreen> {
  Rules? _rules;

  ShieldPlatform get platform => widget.store.platform;

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    final r = await platform.rules();
    if (mounted) setState(() => _rules = r);
  }

  Future<void> _add(bool allow, {bool isIp = false}) async {
    final d = await UiDialog.prompt(
      context,
      title: allow
          ? (isIp ? 'Always allow IP or CIDR' : 'Always allow (Not blocking)')
          : (isIp ? 'Always block IP or CIDR' : 'Always block'),
      message: isIp
          ? 'Matches resolved DNS answers and direct TCP/UDP network calls (e.g. 203.0.113.5 or 198.51.100.0/24).'
          : 'Enter a domain (and all subdomains) or an IP/CIDR address.',
      label: isIp ? 'IP address or CIDR' : 'Domain or IP',
      hint: isIp ? '203.0.113.5' : (allow ? 'amazon.in or 198.51.100.5' : 'ads.example.com or 203.0.113.0/24'),
      confirmLabel: allow ? 'Allow' : 'Block',
      keyboardType: TextInputType.url,
    );
    if (d == null || d.trim().isEmpty || !mounted) return;
    try {
      if (isIp) {
        await platform.addIpRule(d, allow: allow);
      } else {
        await platform.addRule(d, allow: allow);
      }
      await _load();
      await widget.store.refresh();
    } on PlatformException catch (e) {
      if (mounted) context.showToast(e.message ?? 'Invalid domain or IP address.', status: UiStatus.danger);
    }
  }

  Future<void> _removeDomain(String d, bool allow) async {
    await platform.removeRule(d, allow: allow);
    await _load();
    await widget.store.refresh();
  }

  Future<void> _removeIp(String ip, bool allow) async {
    await platform.removeIpRule(ip, allow: allow);
    await _load();
    await widget.store.refresh();
  }

  Widget _group({
    required String header,
    required String footer,
    required List<String> domains,
    required List<String> ips,
    required bool allow,
  }) {
    return UiListGroup(
      header: header,
      footer: footer,
      children: [
        for (final d in domains)
          UiListTile(
            d,
            subtitle: 'Domain',
            icon: allow ? Icons.check_rounded : Icons.block_rounded,
            iconStatus: allow ? UiStatus.success : UiStatus.danger,
            dense: true,
            trailing: UiIconButton(
              Icons.close_rounded,
              tooltip: 'Remove',
              size: UiSize.sm,
              onPressed: () => _removeDomain(d, allow),
            ),
          ),
        for (final ip in ips)
          UiListTile(
            ip,
            subtitle: 'IP / CIDR',
            icon: Icons.lan_rounded,
            iconStatus: allow ? UiStatus.success : UiStatus.danger,
            dense: true,
            trailing: UiIconButton(
              Icons.close_rounded,
              tooltip: 'Remove',
              size: UiSize.sm,
              onPressed: () => _removeIp(ip, allow),
            ),
          ),
        UiListTile(
          allow ? 'Allow a domain or IP' : 'Block a domain or IP',
          icon: Icons.add_rounded,
          iconStatus: UiStatus.neutral,
          onTap: () => _add(allow),
        ),
        UiListTile(
          allow ? 'Allow an IP / CIDR' : 'Block an IP / CIDR',
          icon: Icons.lan_rounded,
          iconStatus: UiStatus.neutral,
          onTap: () => _add(allow, isIp: true),
        ),
      ],
    );
  }

  @override
  Widget build(BuildContext context) {
    final r = _rules;
    return UiScaffold(
      appBar: const UiAppBar(title: 'My rules'),
      scrollable: true,
      onRefresh: _load,
      body: r == null
          ? const UiSkeletonList(count: 4, avatar: false)
          : UiColumn(
              gap: UiSpace.lg,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                if (r.safeDomainsCount > 0)
                  UiAlert(
                    '${r.safeDomainsCount} built-in safe domains (Amazon, WhatsApp, video calls, payments and login) '
                    'are automatically allowed unless you explicitly block them below.',
                    status: UiStatus.info,
                  ),
                _group(
                  header: 'Always allow (Not blocking)',
                  footer: 'Never blocked by lists, ad heuristics or CNAME uncloaking.',
                  domains: r.allow,
                  ips: r.ipAllow,
                  allow: true,
                ),
                _group(
                  header: 'Always block',
                  footer: 'Domains return 0.0.0.0; blocked IPs/CIDRs also drop direct TCP and UDP network calls.',
                  domains: r.block,
                  ips: r.ipBlock,
                  allow: false,
                ),
                if (r.apps.isNotEmpty)
                  UiListGroup(
                    header: 'Apps with their own rules',
                    footer: 'An app rule wins over the global rules above.',
                    children: [
                      for (final e in r.apps.entries)
                        UiListTile(
                          e.value.label,
                          subtitle:
                              '${e.value.block.length + e.value.ipBlock.length} blocked · '
                              '${e.value.allow.length + e.value.ipAllow.length} allowed',
                          leading: AppIcon(e.key),
                          chevron: true,
                          onTap: () async {
                            await Navigator.of(context).push(
                              MaterialPageRoute<void>(
                                builder: (_) => AppDetailScreen(store: widget.store, app: e.key, label: e.value.label),
                              ),
                            );
                            await _load();
                          },
                        ),
                    ],
                  ),
              ],
            ),
    );
  }
}

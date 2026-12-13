import 'package:flutter/material.dart';
import 'package:theme/theme.dart';

import '../shield/shield_platform.dart';
import '../shield/shield_store.dart';
import '../widgets/app_icon.dart';
import 'rules_screen.dart';

enum _AppFilter { all, excluded, filtered, gamesBrowsers }

/// Manage the "Not blocking" list: apps that bypass NetShield completely
/// (auto-detected safe apps such as WhatsApp, Amazon, banking, calls, plus any
/// app you add). All other apps (Chrome, browsers, games, etc.) stay blocked.
class BypassScreen extends StatefulWidget {
  const BypassScreen({super.key, required this.store});

  final ShieldStore store;

  @override
  State<BypassScreen> createState() => _BypassScreenState();
}

class _BypassScreenState extends State<BypassScreen> {
  List<InstalledApp>? _apps;
  final Map<String, bool> _bypass = {};
  _AppFilter _filter = _AppFilter.all;
  String _query = '';
  bool _system = false;
  bool _autoDetect = true;

  @override
  void initState() {
    super.initState();
    _autoDetect = widget.store.status?.autoExcludeSafeApps ?? true;
    _load();
  }

  Future<void> _load() async {
    final apps = await widget.store.platform.installedApps();
    final st = await widget.store.platform.status();
    if (!mounted) return;
    setState(() {
      _apps = apps;
      _autoDetect = st.autoExcludeSafeApps;
      _bypass.clear();
      for (final a in apps) {
        _bypass[a.app] = a.bypass;
      }
    });
  }

  Future<void> _set(InstalledApp a, bool on) async {
    setState(() => _bypass[a.app] = on);
    await widget.store.platform.setBypass(a.app, on);
    if (!mounted) return;
    context.showToast(
      on ? '${a.label} added to Not blocking.' : '${a.label} will now have ads blocked.',
    );
  }

  Future<void> _toggleAuto(bool on) async {
    setState(() => _autoDetect = on);
    await widget.store.platform.setOption('autoExcludeSafeApps', on);
    await _load();
    await widget.store.refresh();
  }

  Future<void> _resetDefaults() async {
    final ok = await UiDialog.confirm(
      context,
      title: 'Reset Not blocking defaults?',
      message: 'Restores auto-detected safe apps (WhatsApp, Amazon, banking, calls, shopping) and filters Chrome, games and all other apps.',
      confirmLabel: 'Reset',
    );
    if (!ok) return;
    await widget.store.platform.resetBypassDefaults();
    await _load();
    await widget.store.refresh();
    if (mounted) context.showToast('Not blocking defaults restored.', status: UiStatus.success);
  }

  String _subtitle(InstalledApp a, bool excluded) {
    final parts = <String>[
      if (a.category != 'other') a.categoryLabel else a.app,
      if (excluded && a.autoExcluded) 'Auto-safe',
      if (excluded && !a.autoExcluded) 'Custom',
      if (!excluded) 'Ads blocked',
    ];
    return parts.join(' · ');
  }

  @override
  Widget build(BuildContext context) {
    final apps = _apps;
    final excludedCount = apps?.where((a) => _bypass[a.app] ?? false).length ?? 0;
    final shown = apps
        ?.where((a) => _system || !a.system || (_bypass[a.app] ?? false))
        .where((a) {
          final ex = _bypass[a.app] ?? false;
          return switch (_filter) {
            _AppFilter.all => true,
            _AppFilter.excluded => ex,
            _AppFilter.filtered => !ex,
            _AppFilter.gamesBrowsers => a.game || a.browser,
          };
        })
        .where(
          (a) =>
              _query.isEmpty ||
              a.label.toLowerCase().contains(_query) ||
              a.app.toLowerCase().contains(_query) ||
              a.categoryLabel.toLowerCase().contains(_query),
        )
        .toList();
    shown?.sort((x, y) {
      final bx = (_bypass[x.app] ?? false) ? 0 : 1;
      final by = (_bypass[y.app] ?? false) ? 0 : 1;
      return bx != by ? bx - by : x.label.toLowerCase().compareTo(y.label.toLowerCase());
    });

    return UiScaffold(
      appBar: UiAppBar(
        title: 'Not blocking',
        actions: [
          UiIconButton(Icons.restart_alt_rounded, tooltip: 'Reset defaults', onPressed: _resetDefaults),
        ],
      ),
      scrollable: true,
      onRefresh: _load,
      body: UiColumn(
        gap: UiSpace.lg,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          UiAlert(
            'Apps turned ON here bypass NetShield completely so calls, shopping and payments never break. '
            'Every other app (Chrome, browsers, games and more) has ads blocked.',
            title: apps == null ? 'Not blocking list' : '$excludedCount apps not blocked',
            status: UiStatus.info,
          ),
          UiListGroup(
            children: [
              UiSwitchTile(
                'Auto-detect safe apps',
                subtitle: 'Keep WhatsApp, Amazon, calls, shopping and banking unblocked; always filter Chrome and games',
                icon: Icons.auto_awesome_rounded,
                value: _autoDetect,
                onChanged: _toggleAuto,
              ),
              UiListTile(
                'Not blocked domains & IPs',
                subtitle: 'Allow or block specific domains, IP addresses and CIDRs',
                icon: Icons.rule_rounded,
                chevron: true,
                onTap: () => Navigator.of(context).push(
                  MaterialPageRoute<void>(builder: (_) => RulesScreen(store: widget.store)),
                ),
              ),
            ],
          ),
          UiSearchField(
            hint: 'Search apps, packages or categories',
            onChanged: (v) => setState(() => _query = v.trim().toLowerCase()),
          ),
          UiChoiceChips<_AppFilter>(
            options: [
              const UiChoice(_AppFilter.all, 'All'),
              UiChoice(_AppFilter.excluded, 'Not blocked ($excludedCount)', icon: Icons.check_circle_outline_rounded),
              const UiChoice(_AppFilter.filtered, 'Blocked ads', icon: Icons.shield_rounded),
              const UiChoice(_AppFilter.gamesBrowsers, 'Games & browsers', icon: Icons.sports_esports_rounded),
            ],
            value: _filter,
            size: UiSize.sm,
            onChanged: (v) => setState(() => _filter = v),
          ),
          UiSwitch(_system, label: 'Show system apps', onChanged: (v) => setState(() => _system = v)),
          if (shown == null)
            const UiSkeletonList(count: 8)
          else if (shown.isEmpty)
            const UiEmptyState(title: 'No apps found', icon: Icons.search_off_rounded, compact: true)
          else
            UiListGroup(
              header: 'Installed apps',
              footer: 'Turn ON to add an app to the Not blocking list. Turn OFF to block ads in that app.',
              children: [
                for (final a in shown)
                  UiListTile(
                    a.label,
                    subtitle: _subtitle(a, _bypass[a.app] ?? false),
                    leading: AppIcon(a.app),
                    trailing: UiSwitch(_bypass[a.app] ?? false, onChanged: (v) => _set(a, v)),
                    onTap: () => _set(a, !(_bypass[a.app] ?? false)),
                  ),
              ],
            ),
        ],
      ),
    );
  }
}

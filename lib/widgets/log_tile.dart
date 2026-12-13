import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:theme/theme.dart';

import '../shield/shield_platform.dart';
import 'app_icon.dart';

String clock(DateTime t) =>
    '${t.hour.toString().padLeft(2, '0')}:${t.minute.toString().padLeft(2, '0')}:${t.second.toString().padLeft(2, '0')}';

/// One request in the log: domain, app, time and whether it was blocked.
class LogTile extends StatelessWidget {
  const LogTile(this.entry, {super.key, this.showApp = true, this.onChanged});

  final LogEntry entry;
  final bool showApp;

  /// Called after the user added a rule from the action sheet.
  final VoidCallback? onChanged;

  @override
  Widget build(BuildContext context) {
    final e = entry;
    final v = e.verdict;
    return UiListTile(
      e.domain,
      subtitle: [if (showApp) e.label, clock(e.time), if (v != Verdict.allowed) v.label].join(' · '),
      leading: showApp ? AppIcon(e.app) : null,
      icon: showApp ? null : (v.blocked ? Icons.block_rounded : Icons.check_rounded),
      iconStatus: v.blocked ? UiStatus.danger : UiStatus.success,
      trailing: UiStatusPill(
        v.blocked ? 'Blocked' : (v == Verdict.error ? 'Failed' : 'Allowed'),
        status: v.blocked ? UiStatus.danger : (v == Verdict.error ? UiStatus.warning : UiStatus.success),
      ),
      dense: true,
      onTap: () async {
        if (await showRuleActions(context, domain: e.domain, app: e.isPackage ? e.app : null, appLabel: e.label, entry: e)) {
          onChanged?.call();
        }
      },
    );
  }
}

final _ipv4Pattern = RegExp(r'^\d{1,3}(?:\.\d{1,3}){3}$');
final _ipv6Pattern = RegExp(r'^[0-9a-fA-F:]+$');

String? _extractIp(LogEntry? entry, String domain) {
  String? candidate(String? raw) {
    if (raw == null || raw.isEmpty) return null;
    for (final token in raw.trim().split(RegExp(r'\s+'))) {
      final host = token.startsWith('[') ? token.substring(1).split(']').first : token.split(':').first;
      if (_ipv4Pattern.hasMatch(host) && host != '0.0.0.0') return host;
      if (token.contains(':') && _ipv6Pattern.hasMatch(token) && token != '::') return token;
    }
    return null;
  }

  return candidate(entry?.detail) ?? candidate(domain);
}

/// Block or allow [domain] (or its IP) everywhere or only for [app]. True when a rule was saved.
Future<bool> showRuleActions(
  BuildContext context, {
  required String domain,
  String? app,
  String? appLabel,
  LogEntry? entry,
  ShieldPlatform platform = const ShieldPlatform(),
}) async {
  final ip = _extractIp(entry, domain);
  final isIpTarget = ip != null && ip == domain;
  final details = entry == null
      ? null
      : [
          entry.verdict.label,
          '${entry.typeName} request',
          if (entry.detail != null)
            entry.verdict == Verdict.blockedCname ? 'hides ${entry.detail}' : 'answer ${entry.detail}',
          '${entry.ms} ms',
        ].join(' · ');
  final action = await UiActionSheet.show<String>(
    context,
    title: domain,
    message: details,
    actions: [
      const UiSheetAction('Block everywhere', value: 'block', icon: Icons.block_rounded, destructive: true),
      const UiSheetAction('Allow everywhere', value: 'allow', icon: Icons.check_circle_outline_rounded),
      if (app != null) ...[
        UiSheetAction('Block only in ${appLabel ?? app}', value: 'block-app', icon: Icons.phonelink_lock_rounded),
        UiSheetAction('Allow only in ${appLabel ?? app}', value: 'allow-app', icon: Icons.phonelink_rounded),
      ],
      if (ip != null && !isIpTarget) ...[
        UiSheetAction('Block IP $ip', value: 'block-ip', icon: Icons.lan_rounded, destructive: true),
        UiSheetAction('Allow IP $ip', value: 'allow-ip', icon: Icons.lan_rounded),
      ],
      const UiSheetAction('Copy', value: 'copy', icon: Icons.copy_rounded),
    ],
  );
  if (action == null || !context.mounted) return false;
  if (action == 'copy') {
    await Clipboard.setData(ClipboardData(text: domain));
    if (context.mounted) context.showToast('Copied $domain');
    return false;
  }
  final allow = action.startsWith('allow');
  if (action.endsWith('-ip') && ip != null) {
    try {
      final saved = await platform.addIpRule(ip, allow: allow);
      if (context.mounted) {
        context.showToast('${allow ? 'Allowed' : 'Blocked'} IP $saved.', status: UiStatus.success);
      }
      return true;
    } on PlatformException catch (e) {
      if (context.mounted) context.showToast(e.message ?? 'Could not save the IP rule.', status: UiStatus.danger);
      return false;
    }
  }
  final forApp = action.endsWith('-app') ? app : null;
  try {
    final d = await platform.addRule(domain, allow: allow, app: forApp);
    if (context.mounted) {
      final where = forApp == null ? 'everywhere' : 'in ${appLabel ?? app}';
      context.showToast(
        '${allow ? 'Allowed' : 'Blocked'} $d $where. Apps may keep a cached answer for a minute.',
        status: UiStatus.success,
      );
    }
    return true;
  } on PlatformException catch (e) {
    if (context.mounted) context.showToast(e.message ?? 'Could not save the rule.', status: UiStatus.danger);
    return false;
  }
}

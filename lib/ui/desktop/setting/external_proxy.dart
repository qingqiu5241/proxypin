/*
 * Copyright 2023 Hongen Wang
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
import 'package:flutter/material.dart';
import 'package:proxypin/l10n/app_localizations.dart';
import 'package:proxypin/network/bin/configuration.dart';
import 'package:proxypin/network/channel/host_port.dart';
import 'package:proxypin/ui/component/widgets.dart';

/// @author wanghongen
/// 2023/10/8
class ExternalProxyDialog extends StatefulWidget {
  final Configuration configuration;

  const ExternalProxyDialog({super.key, required this.configuration});

  @override
  State<StatefulWidget> createState() {
    return _ExternalProxyDialogState();
  }
}

class _ExternalProxyDialogState extends State<ExternalProxyDialog> {
  final formKey = GlobalKey<FormState>();
  late ProxyInfo externalProxy;
  final proxiesController = TextEditingController();
  final ruleProxiesController = TextEditingController();
  late bool tlsEnabled;
  final tlsDefaultController = TextEditingController();
  final tlsRulesController = TextEditingController();

  AppLocalizations get localizations => AppLocalizations.of(context)!;

  bool get hasBatchProxy =>
      ProxyInfo.parseLines(proxiesController.text).isNotEmpty ||
      ProxyInfo.parseRules(ruleProxiesController.text).isNotEmpty;

  @override
  void initState() {
    super.initState();
    externalProxy = ProxyInfo();
    if (widget.configuration.externalProxy != null) {
      externalProxy = ProxyInfo.fromJson(widget.configuration.externalProxy!.toJson());
    }
    proxiesController.text = externalProxy.formatProxies();
    if (proxiesController.text.isEmpty && externalProxy.port != null) {
      proxiesController.text = externalProxy.formatLine();
    }
    ruleProxiesController.text = externalProxy.formatRules();
    tlsEnabled = widget.configuration.tlsImpersonationEnabled;
    tlsDefaultController.text = widget.configuration.tlsDefaultImpersonate;
    tlsRulesController.text =
        widget.configuration.tlsRules.map((rule) => '[${rule.hostPattern}]\n${rule.impersonate}').join('\n\n');
  }

  @override
  void dispose() {
    proxiesController.dispose();
    ruleProxiesController.dispose();
    tlsDefaultController.dispose();
    tlsRulesController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
        scrollable: true,
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(10.0)),
        title: Text(localizations.externalProxy, style: const TextStyle(fontSize: 15)),
        actions: [
          TextButton(
              onPressed: () {
                Navigator.of(context).pop();
              },
              child: Text(localizations.cancel)),
          TextButton(
              onPressed: () async {
                if (!formKey.currentState!.validate()) {
                  return;
                }
                submit();
              },
              child: Text(localizations.confirm))
        ],
        content: Form(
            key: formKey,
            child: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.start, children: [
              const SizedBox(height: 10),
              Row(children: [
                Expanded(child: Text('${localizations.enable}:')),
                Expanded(
                    child: SwitchWidget(
                  value: externalProxy.enabled,
                  scale: 0.85,
                  onChanged: (val) {
                    externalProxy.enabled = val;
                    if (val) externalProxy.resetSticky();
                  },
                ))
              ]),
              Row(children: [
                const Expanded(child: Text('\u56fa\u5b9a\u4e00\u6761\u4ee3\u7406')),
                Expanded(
                    child: SwitchWidget(
                  value: externalProxy.sticky,
                  scale: 0.85,
                  onChanged: (val) {
                    externalProxy.sticky = val;
                    externalProxy.resetSticky();
                  },
                ))
              ]),
              const SizedBox(height: 10),
              const Text('\u9ed8\u8ba4\u4ee3\u7406\u6c60', style: TextStyle(fontWeight: FontWeight.w500)),
              const SizedBox(height: 8),
              TextFormField(
                controller: proxiesController,
                minLines: 3,
                maxLines: 6,
                validator: (_) => externalProxy.enabled && !hasBatchProxy ? localizations.cannotBeEmpty : null,
                decoration: const InputDecoration(
                  hintText: '\u4e00\u884c\u4e00\u4e2a: host:port:user:pass\n127.0.0.1:8080',
                  contentPadding: EdgeInsets.symmetric(horizontal: 8, vertical: 8),
                  border: OutlineInputBorder(),
                ),
              ),
              const SizedBox(height: 10),
              const Text('\u57df\u540d\u4ee3\u7406\u6c60', style: TextStyle(fontWeight: FontWeight.w500)),
              const SizedBox(height: 8),
              TextFormField(
                controller: ruleProxiesController,
                minLines: 3,
                maxLines: 8,
                decoration: const InputDecoration(
                  hintText: '[*.yes24.com]\n\u4e00\u884c\u4e00\u4e2a: host:port:user:pass',
                  contentPadding: EdgeInsets.symmetric(horizontal: 8, vertical: 8),
                  border: OutlineInputBorder(),
                ),
              ),
              const SizedBox(height: 10),
              Row(children: [
                const Expanded(child: Text('TLS 指纹转发')),
                Expanded(
                    child: SwitchWidget(
                  value: tlsEnabled,
                  scale: 0.85,
                  onChanged: (val) => tlsEnabled = val,
                ))
              ]),
              const SizedBox(height: 8),
              TextFormField(
                controller: tlsDefaultController,
                decoration: const InputDecoration(
                  labelText: '默认指纹',
                  hintText: 'chrome110',
                  contentPadding: EdgeInsets.symmetric(horizontal: 8, vertical: 8),
                  border: OutlineInputBorder(),
                ),
              ),
              const SizedBox(height: 8),
              TextFormField(
                controller: tlsRulesController,
                minLines: 3,
                maxLines: 8,
                decoration: const InputDecoration(
                  labelText: 'TLS 指纹域名',
                  hintText: '[*.yes24.com]\nchrome110\n\n[*.ticketlink.co.kr]\nchrome131_android',
                  contentPadding: EdgeInsets.symmetric(horizontal: 8, vertical: 8),
                  border: OutlineInputBorder(),
                ),
              ),
            ])));
  }

  void submit() {
    externalProxy.proxies = ProxyInfo.parseLines(proxiesController.text);
    externalProxy.rules = ProxyInfo.parseRules(ruleProxiesController.text);
    externalProxy.resetSticky();
    widget.configuration.externalProxy = externalProxy;
    widget.configuration.tlsImpersonationEnabled = tlsEnabled;
    widget.configuration.tlsDefaultImpersonate =
        tlsDefaultController.text.trim().isEmpty ? 'chrome110' : tlsDefaultController.text.trim();
    widget.configuration.tlsRules = _parseTlsRules(tlsRulesController.text);
    widget.configuration.flushConfig();

    if (!mounted) return;
    Navigator.of(context).pop();
  }

  List<TlsRule> _parseTlsRules(String text) {
    final rules = <TlsRule>[];
    String? hostPattern;
    for (final rawLine in text.split(RegExp(r'\r?\n'))) {
      final line = rawLine.trim();
      if (line.isEmpty || line.startsWith('#')) continue;
      if (line.startsWith('[') && line.endsWith(']')) {
        hostPattern = line.substring(1, line.length - 1).trim();
        continue;
      }
      if (hostPattern != null) {
        rules.add(TlsRule(hostPattern, line));
        hostPattern = null;
      }
    }
    return rules;
  }
}

#!/usr/bin/env ruby
# Adds the PacketTunnel network extension to the Flutter Runner project and links the Go core (Ajkcore.xcframework).
#
# Usage (after `flutter create --platforms=ios .`, copying ios_overlay/ into ios/ and building the Go core with
# `sh tools/build_gocore.sh`):   cd ios && ruby tools/setup_ios.rb
#
# Safe to run again: an existing project made for the old Swift core is migrated (Core/*.swift removed from both
# targets, the Go framework linked instead).
require 'xcodeproj'

IOS_MIN = '13.0'   # Go core + iOS 13 fallbacks in Swift: every iPhone that runs iOS 13 or newer (6s / SE and later)

proj_path = File.expand_path('../Runner.xcodeproj', __dir__)
fw_rel    = 'Frameworks/Ajkcore.xcframework'
abort("#{fw_rel} not found: build it first (sh tools/build_gocore.sh)") unless File.directory?(File.expand_path("../#{fw_rel}", __dir__))

proj = Xcodeproj::Project.open(proj_path)
runner = proj.targets.find { |t| t.name == 'Runner' } or abort('Runner target not found')
base_id = runner.build_configurations.first.build_settings['PRODUCT_BUNDLE_IDENTIFIER'] || 'com.ajkvpn.kh'
ext_id  = "#{base_id}.PacketTunnel"
team    = runner.build_configurations.first.build_settings['DEVELOPMENT_TEAM']

ext = proj.targets.find { |t| t.name == 'PacketTunnel' }
fresh = ext.nil?

if fresh
  ext = proj.new_target(:app_extension, 'PacketTunnel', :ios, IOS_MIN)
  tun = proj.main_group.find_subpath('PacketTunnel', true)
  tun.set_source_tree('<group>'); tun.set_path('PacketTunnel')
  prov = tun.new_file('PacketTunnelProvider.swift')
  tun.new_file('Info.plist'); tun.new_file('PacketTunnel.entitlements')
  ext.add_file_references([prov])

  runner_group = proj.main_group['Runner']
  bridge = runner_group.new_file('VpnBridge.swift')
  qr = runner_group.new_file('QrBridge.swift')
  runner_group.new_file('Runner.entitlements')
  runner.add_file_references([bridge, qr])

  embed = runner.new_copy_files_build_phase('Embed App Extensions')
  embed.symbol_dst_subfolder_spec = :plug_ins
  bf = embed.add_file_reference(ext.product_reference)
  bf.settings = { 'ATTRIBUTES' => ['RemoveHeadersOnCopy'] }
  runner.add_dependency(ext)
  thin = runner.build_phases.find { |p| p.respond_to?(:name) && p.name.to_s =~ /Thin Binary/ }
  if thin
    runner.build_phases.delete(embed)
    runner.build_phases.insert(runner.build_phases.index(thin), embed)   # avoids the Xcode "dependency cycle" with Flutter's script phases
  end
end

# ---- Control Center button + widget (AjkWidget), and the files it shares with the app and the tunnel
WIDGET_MIN = '17.0'   # one-tap widgets need iOS 17, the Control Center button iOS 18; older iPhones just do not show them
widget = proj.targets.find { |t| t.name == 'AjkWidget' }
if widget.nil?
  widget = proj.new_target(:app_extension, 'AjkWidget', :ios, WIDGET_MIN)
  wg = proj.main_group.find_subpath('AjkWidget', true)
  wg.set_source_tree('<group>'); wg.set_path('AjkWidget')
  ui = wg.new_file('AjkWidget.swift')
  wg.new_file('Info.plist'); wg.new_file('AjkWidget.entitlements')
  sg = proj.main_group.find_subpath('Shared', true)
  sg.set_source_tree('<group>'); sg.set_path('Shared')
  names  = sg.new_file('VpnWidgets.swift')
  toggle = sg.new_file('VpnToggle.swift')
  shortcuts = proj.main_group['Runner'].new_file('VpnShortcuts.swift')
  widget.add_file_references([ui, names, toggle])
  runner.add_file_references([names, toggle, shortcuts])
  ext.add_file_references([names])
  embed = runner.copy_files_build_phases.find { |p| p.name == 'Embed App Extensions' } or abort('Embed App Extensions phase not found')
  embed.add_file_reference(widget.product_reference).settings = { 'ATTRIBUTES' => ['RemoveHeadersOnCopy'] }
  runner.add_dependency(widget)
end

# ---- migrate: the Swift core is gone (now gocore/, linked as Ajkcore.xcframework)
[runner, ext].each do |t|
  t.source_build_phase.files.select { |f| f.file_ref && f.file_ref.real_path.to_s.include?('/Core/') }.each do |f|
    t.source_build_phase.remove_build_file(f)
  end
end
if (core = proj.main_group['Core'])
  core.recursive_children.select { |c| c.is_a?(Xcodeproj::Project::Object::PBXFileReference) }.each(&:remove_from_project)
  core.remove_from_project
end

# ---- link the Go core into both targets (static framework: linked, not embedded)
fwg = proj.main_group.find_subpath('Frameworks', true)
fw_ref = fwg.files.find { |f| f.path.to_s.end_with?('Ajkcore.xcframework') } ||
         fwg.new_reference(fw_rel).tap { |r| r.source_tree = 'SOURCE_ROOT'; r.last_known_file_type = 'wrapper.xcframework' }
[runner, ext].each do |t|
  t.frameworks_build_phase.add_file_reference(fw_ref, true) unless t.frameworks_build_phase.files_references.include?(fw_ref)
end   # -lresolv (Go's DNS resolver on Apple platforms) is added to OTHER_LDFLAGS below

ext.build_configurations.each do |c|
  s = c.build_settings
  s['PRODUCT_BUNDLE_IDENTIFIER'] = ext_id
  s['INFOPLIST_FILE'] = 'PacketTunnel/Info.plist'
  s['CODE_SIGN_ENTITLEMENTS'] = 'PacketTunnel/PacketTunnel.entitlements'
  s['SWIFT_VERSION'] = '5.0'
  s['IPHONEOS_DEPLOYMENT_TARGET'] = IOS_MIN
  s['TARGETED_DEVICE_FAMILY'] = '1,2'
  s['SKIP_INSTALL'] = 'YES'
  s['PRODUCT_NAME'] = '$(TARGET_NAME)'
  s['MARKETING_VERSION'] = '1.4.0'
  s['CURRENT_PROJECT_VERSION'] = '1'
  s['LD_RUNPATH_SEARCH_PATHS'] = '$(inherited) @executable_path/Frameworks @executable_path/../../Frameworks'
  s['DEVELOPMENT_TEAM'] = team if team
  s['CODE_SIGN_STYLE'] = 'Automatic'
  s['ENABLE_BITCODE'] = 'NO'
  s['DEAD_CODE_STRIPPING'] = 'YES'
  s['OTHER_LDFLAGS'] = ['$(inherited)', '-lresolv', '-Wl,-weak_framework,WidgetKit']   # iOS 13 has no WidgetKit
end
widget.build_configurations.each do |c|
  s = c.build_settings
  s['PRODUCT_BUNDLE_IDENTIFIER'] = "#{base_id}.Widget"
  s['INFOPLIST_FILE'] = 'AjkWidget/Info.plist'
  s['CODE_SIGN_ENTITLEMENTS'] = 'AjkWidget/AjkWidget.entitlements'
  s['SWIFT_VERSION'] = '5.0'
  s['IPHONEOS_DEPLOYMENT_TARGET'] = WIDGET_MIN
  s['TARGETED_DEVICE_FAMILY'] = '1,2'
  s['SKIP_INSTALL'] = 'YES'
  s['PRODUCT_NAME'] = '$(TARGET_NAME)'
  s['MARKETING_VERSION'] = '1.4.0'
  s['CURRENT_PROJECT_VERSION'] = '1'
  s['LD_RUNPATH_SEARCH_PATHS'] = '$(inherited) @executable_path/Frameworks @executable_path/../../Frameworks'
  s['DEVELOPMENT_TEAM'] = team if team
  s['CODE_SIGN_STYLE'] = 'Automatic'
  s['ENABLE_BITCODE'] = 'NO'
end
runner.build_configurations.each do |c|
  s = c.build_settings
  s['CODE_SIGN_ENTITLEMENTS'] = 'Runner/Runner.entitlements'
  s['IPHONEOS_DEPLOYMENT_TARGET'] = IOS_MIN
  s['ENABLE_BITCODE'] = 'NO'
  ld = Array(s['OTHER_LDFLAGS'] || ['$(inherited)'])
  s['OTHER_LDFLAGS'] = (ld + ['-lresolv', '-Wl,-weak_framework,WidgetKit', '-Wl,-weak_framework,AppIntents']).uniq
end
proj.build_configurations.each { |c| c.build_settings['IPHONEOS_DEPLOYMENT_TARGET'] = IOS_MIN }

proj.save
puts(fresh ? "PacketTunnel added (bundle id #{ext_id}), Go core linked." : 'Project migrated to the Go core (Ajkcore.xcframework).')
puts "Minimum iOS: #{IOS_MIN}. Open ios/Runner.xcworkspace, pick your Team for ALL THREE targets, and enable"
puts "the 'Network Extensions' capability (Packet Tunnel) for the App IDs in your Apple Developer account."

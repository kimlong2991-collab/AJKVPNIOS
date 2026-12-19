#!/usr/bin/env ruby
# Links HevSocks5Tunnel.xcframework (static) into the PacketTunnel extension only. Safe to run again.
require 'xcodeproj'
fw_rel = 'Frameworks/HevSocks5Tunnel.xcframework'
abort("#{fw_rel} not found: build it first (sh tools/build_hev_ios.sh)") unless File.directory?(File.expand_path("../#{fw_rel}", __dir__))
proj = Xcodeproj::Project.open(File.expand_path('../Runner.xcodeproj', __dir__))
ext = proj.targets.find { |t| t.name == 'PacketTunnel' } or abort('PacketTunnel target not found (run tools/setup_ios.rb first)')
fwg = proj.main_group.find_subpath('Frameworks', true)
ref = fwg.files.find { |f| f.path.to_s.end_with?('HevSocks5Tunnel.xcframework') } ||
      fwg.new_reference(fw_rel).tap { |r| r.source_tree = 'SOURCE_ROOT'; r.last_known_file_type = 'wrapper.xcframework' }
ext.frameworks_build_phase.add_file_reference(ref, true) unless ext.frameworks_build_phase.files_references.include?(ref)
proj.save
puts 'hev-socks5-tunnel linked into PacketTunnel.'

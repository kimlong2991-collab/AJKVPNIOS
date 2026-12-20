#!/bin/sh
# Registers the ajk:// URL scheme (open links from Telegram / Safari) and Flutter deep linking in Runner/Info.plist.
P="$(dirname "$0")/../Runner/Info.plist"
B=/usr/libexec/PlistBuddy
$B -c "Set :CFBundleDisplayName 'AJKVPN'" "$P" 2>/dev/null || $B -c "Add :CFBundleDisplayName string 'AJKVPN'" "$P"
$B -c "Delete :CFBundleURLTypes" "$P" 2>/dev/null
$B -c "Add :CFBundleURLTypes array" "$P"
$B -c "Add :CFBundleURLTypes:0 dict" "$P"
$B -c "Add :CFBundleURLTypes:0:CFBundleURLName string com.ajkvpn.kh" "$P"
$B -c "Add :CFBundleURLTypes:0:CFBundleURLSchemes array" "$P"
$B -c "Add :CFBundleURLTypes:0:CFBundleURLSchemes:0 string ajk" "$P"
$B -c "Set :FlutterDeepLinkingEnabled true" "$P" 2>/dev/null || $B -c "Add :FlutterDeepLinkingEnabled bool true" "$P"
# Camera = QR scanner. Photo library (add only) = "Save Image" in the share menu of a QR code. iOS closes the app without these texts.
CAM="AJKVPN uses the camera to scan server QR codes."
PHOTO="AJKVPN saves the QR code picture to your photos when you choose Save Image."
$B -c "Set :NSCameraUsageDescription '$CAM'" "$P" 2>/dev/null || $B -c "Add :NSCameraUsageDescription string '$CAM'" "$P"
$B -c "Set :NSPhotoLibraryAddUsageDescription '$PHOTO'" "$P" 2>/dev/null || $B -c "Add :NSPhotoLibraryAddUsageDescription string '$PHOTO'" "$P"
# Share VPN over Hotspot: other devices connect to the proxy on this iPhone (local network).
LAN="AJKVPN shares the VPN with devices on your Personal Hotspot when you turn on Share VPN over Hotspot."
$B -c "Set :NSLocalNetworkUsageDescription '$LAN'" "$P" 2>/dev/null || $B -c "Add :NSLocalNetworkUsageDescription string '$LAN'" "$P"
echo "Info.plist patched"

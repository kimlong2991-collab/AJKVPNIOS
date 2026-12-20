import UIKit
import Flutter
import AVFoundation
import PhotosUI
import Vision
import CoreImage

/// Flutter <-> native for QR codes (same features as the Android app): full screen scanner, QR picture with the
/// app icon, and the iOS share menu.
final class QrBridge: NSObject {
    static let shared = QrBridge()
    private var scanResult: FlutterResult?

    func register(_ messenger: FlutterBinaryMessenger) {
        FlutterMethodChannel(name: "ajk/qr", binaryMessenger: messenger).setMethodCallHandler { [weak self] call, result in self?.handle(call, result) }
    }

    private func handle(_ call: FlutterMethodCall, _ result: @escaping FlutterResult) {
        let a = call.arguments as? [String: Any] ?? [:]
        switch call.method {
        case "scan":
            guard scanResult == nil else { result(nil); return }
            guard let top = QrBridge.topController() else { result(FlutterError(code: "qr", message: "no window", details: nil)); return }
            let vc = QrScanViewController(a: QrBridge.color(a["a"]), b: QrBridge.color(a["b"]))
            vc.tr = a["tr"] as? [String: String] ?? [:]            // screen texts in the app language
            vc.modalPresentationStyle = .fullScreen
            scanResult = result
            vc.done = { [weak self] text in
                self?.scanResult?(text)
                self?.scanResult = nil
            }
            top.present(vc, animated: true)
        case "render":
            let text = a["text"] as? String ?? ""
            let logo = (a["logo"] as? FlutterStandardTypedData).flatMap { UIImage(data: $0.data) }
            DispatchQueue.global(qos: .userInitiated).async {
                let png = QrArt.draw(text: text, logo: logo, size: 900)?.pngData()
                DispatchQueue.main.async {
                    if let png = png { result(FlutterStandardTypedData(bytes: png)) } else { result(nil) }      // nil = too long for a QR code
                }
            }
        case "sharePng":
            guard let data = (a["png"] as? FlutterStandardTypedData)?.data else { result(false); return }
            let url = FileManager.default.temporaryDirectory.appendingPathComponent("ajk-server-qr.png")
            do { try data.write(to: url, options: .atomic) } catch { result(false); return }
            result(QrBridge.share([url]))
        case "shareText":
            result(QrBridge.share([a["text"] as? String ?? ""]))
        case "wallpaperPick":                        // Theme > Wallpaper > Choose image
            guard let top = QrBridge.topController() else { result(nil); return }
            WallpaperPicker.shared.pick(from: top, result)
        case "wallpaperLoad":
            result(WallpaperPicker.load().map { FlutterStandardTypedData(bytes: $0) })
        case "wallpaperClear":
            WallpaperPicker.clear()
            result(true)
        default: result(FlutterMethodNotImplemented)
        }
    }

    private static func color(_ v: Any?) -> UIColor {
        let x = (v as? NSNumber)?.uint32Value ?? 0xFF7C5CFF
        return UIColor(red: CGFloat((x >> 16) & 0xFF) / 255, green: CGFloat((x >> 8) & 0xFF) / 255, blue: CGFloat(x & 0xFF) / 255, alpha: 1)
    }

    private static func topController() -> UIViewController? {
        let windows = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.flatMap { $0.windows }
        var vc = (windows.first { $0.isKeyWindow } ?? windows.first)?.rootViewController
        while let next = vc?.presentedViewController, !next.isBeingDismissed { vc = next }
        return vc
    }

    private static func share(_ items: [Any]) -> Bool {
        guard let top = topController() else { return false }
        let sheet = UIActivityViewController(activityItems: items, applicationActivities: nil)
        if let pop = sheet.popoverPresentationController {                 // iPad needs an anchor
            pop.sourceView = top.view
            pop.sourceRect = CGRect(x: top.view.bounds.midX, y: top.view.bounds.midY, width: 1, height: 1)
            pop.permittedArrowDirections = []
        }
        top.present(sheet, animated: true)
        return true
    }
}

// ====================================================================== QR picture (same design as Android QrArt)
enum QrArt {
    private static let dark = UIColor(red: 0x07 / 255.0, green: 0x12 / 255.0, blue: 0x4A / 255.0, alpha: 1)
    private static let blue = UIColor(red: 0x0B / 255.0, green: 0x46 / 255.0, blue: 0xB8 / 255.0, alpha: 1)
    private static let quiet: CGFloat = 3

    /// A square picture of `size` px, or nil when the text is too long for a QR code.
    static func draw(text: String, logo: UIImage?, size: CGFloat) -> UIImage? {
        // H survives the icon best; very long links only fit with less error correction (then the icon is smaller)
        var found: (n: Int, dots: [Bool], logo: CGFloat)?
        for (level, share) in [("H", 0.20), ("Q", 0.17), ("M", 0.14)] as [(String, CGFloat)] {
            if let m = modules(text, level) { found = (m.n, m.dots, share); break }
        }
        guard let q = found else { return nil }
        let n = q.n
        let cell = size / (CGFloat(n) + quiet * 2)
        let origin = cell * quiet
        let mid = size / 2
        let logoR = CGFloat(n) * cell * q.logo / 2
        let clearR = logoR + cell * 0.9

        let ink = CGMutablePath()
        // data dots (the three eyes are drawn separately; nothing under the icon)
        for y in 0..<n {
            for x in 0..<n {
                if !q.dots[y * n + x] || isEye(x, y, n) { continue }
                let cx = origin + (CGFloat(x) + 0.5) * cell, cy = origin + (CGFloat(y) + 0.5) * cell
                if (cx - mid) * (cx - mid) + (cy - mid) * (cy - mid) < clearR * clearR { continue }
                ink.addEllipse(in: CGRect(x: cx - cell * 0.47, y: cy - cell * 0.47, width: cell * 0.94, height: cell * 0.94))
            }
        }
        // eyes: rounded ring 7x7 with a rounded 3x3 centre
        for (ex, ey) in [(0, 0), (n - 7, 0), (0, n - 7)] {
            let l = origin + CGFloat(ex) * cell, t = origin + CGFloat(ey) * cell
            let ring = CGPath(roundedRect: CGRect(x: l + cell / 2, y: t + cell / 2, width: cell * 6, height: cell * 6),
                              cornerWidth: cell * 1.9, cornerHeight: cell * 1.9, transform: nil)
            ink.addPath(ring.copy(strokingWithWidth: cell, lineCap: .butt, lineJoin: .miter, miterLimit: 10))
            ink.addPath(CGPath(roundedRect: CGRect(x: l + cell * 2, y: t + cell * 2, width: cell * 3, height: cell * 3),
                               cornerWidth: cell * 0.95, cornerHeight: cell * 0.95, transform: nil))
        }

        let format = UIGraphicsImageRendererFormat()
        format.scale = 1
        format.opaque = true
        return UIGraphicsImageRenderer(size: CGSize(width: size, height: size), format: format).image { ctx in
            let c = ctx.cgContext
            UIColor.white.setFill()
            c.fill(CGRect(x: 0, y: 0, width: size, height: size))

            c.saveGState()
            c.addPath(ink)
            c.clip()
            if let g = CGGradient(colorsSpace: CGColorSpaceCreateDeviceRGB(), colors: [blue.cgColor, dark.cgColor, blue.cgColor] as CFArray, locations: [0, 0.5, 1]) {
                c.drawLinearGradient(g, start: .zero, end: CGPoint(x: size, y: size), options: [])
            }
            c.restoreGState()

            // round app icon on a white disc
            let white = logoR + cell * 0.8
            UIColor.white.setFill()
            c.fillEllipse(in: CGRect(x: mid - white, y: mid - white, width: white * 2, height: white * 2))
            guard let icon = logo else { return }
            let box = CGRect(x: mid - logoR, y: mid - logoR, width: logoR * 2, height: logoR * 2)
            c.saveGState()
            c.addEllipse(in: box)
            c.clip()
            c.interpolationQuality = .high
            icon.draw(in: box)
            c.restoreGState()
            c.setStrokeColor(blue.cgColor)
            c.setLineWidth(cell * 0.35)
            c.strokeEllipse(in: box)
        }
    }

    private static func isEye(_ x: Int, _ y: Int, _ n: Int) -> Bool { (x < 7 && y < 7) || (x >= n - 7 && y < 7) || (x < 7 && y >= n - 7) }

    /// The black / white squares of the code, row by row from the top, without the white border.
    private static func modules(_ text: String, _ level: String) -> (n: Int, dots: [Bool])? {
        guard !text.isEmpty, let filter = CIFilter(name: "CIQRCodeGenerator") else { return nil }
        filter.setValue(Data(text.utf8), forKey: "inputMessage")
        filter.setValue(level, forKey: "inputCorrectionLevel")
        guard let out = filter.outputImage, let cg = CIContext().createCGImage(out, from: out.extent) else { return nil }
        let w = cg.width, h = cg.height
        var px = [UInt8](repeating: 255, count: w * h)
        let drawn = px.withUnsafeMutableBytes { buf -> Bool in
            guard let c = CGContext(data: buf.baseAddress, width: w, height: h, bitsPerComponent: 8, bytesPerRow: w,
                                    space: CGColorSpaceCreateDeviceGray(), bitmapInfo: CGImageAlphaInfo.none.rawValue) else { return false }
            c.interpolationQuality = .none
            c.draw(cg, in: CGRect(x: 0, y: 0, width: w, height: h))
            return true
        }
        guard drawn else { return nil }
        // the eyes touch three sides of the code, so the box around the dark pixels is exactly the code
        var minX = w, minY = h, maxX = -1, maxY = -1
        for y in 0..<h {
            for x in 0..<w where px[y * w + x] < 128 {
                minX = min(minX, x); maxX = max(maxX, x); minY = min(minY, y); maxY = max(maxY, y)
            }
        }
        let n = maxX - minX + 1
        guard n >= 21, n == maxY - minY + 1, (n - 17) % 4 == 0 else { return nil }
        var dots = [Bool](repeating: false, count: n * n)
        for y in 0..<n { for x in 0..<n { dots[y * n + x] = px[(minY + y) * w + minX + x] < 128 } }
        return (n, dots)
    }
}

// ====================================================================== read a picked picture
enum QrImage {
    /// Text of the QR code in the picture, or nil. Slow: call it off the main thread. Everything stays on the phone.
    static func decode(_ image: UIImage) -> String? {
        // a big photo is tried smaller first; a small QR inside a long screenshot needs the bigger sizes
        for side in [1600, 2600, 900] as [CGFloat] {
            guard let cg = flatten(image, side) else { continue }
            if let t = read(cg) { return t }
            // inverted = light QR on a dark background
            let inv = CIImage(cgImage: cg).applyingFilter("CIColorInvert")
            if let flipped = CIContext().createCGImage(inv, from: inv.extent), let t = read(flipped) { return t }
        }
        return nil
    }

    /// Upright, at most `side` px, with a white border (a QR cropped tight or saved as a transparent PNG still reads).
    private static func flatten(_ image: UIImage, _ side: CGFloat) -> CGImage? {
        let w = image.size.width * image.scale, h = image.size.height * image.scale
        guard w > 0, h > 0 else { return nil }
        let k = min(1, side / max(w, h))
        let pad = max(w, h) * k / 16
        let size = CGSize(width: w * k + pad * 2, height: h * k + pad * 2)
        let format = UIGraphicsImageRendererFormat()
        format.scale = 1
        format.opaque = true
        return UIGraphicsImageRenderer(size: size, format: format).image { ctx in
            UIColor.white.setFill()
            ctx.fill(CGRect(origin: .zero, size: size))
            image.draw(in: CGRect(x: pad, y: pad, width: w * k, height: h * k))
        }.cgImage
    }

    private static func read(_ cg: CGImage) -> String? {
        let request = VNDetectBarcodesRequest()
        request.symbologies = [.qr]
        try? VNImageRequestHandler(cgImage: cg, options: [:]).perform([request])
        if let t = request.results?.compactMap({ $0.payloadStringValue }).first(where: { !$0.isEmpty }) { return t }
        let detector = CIDetector(ofType: CIDetectorTypeQRCode, context: nil, options: [CIDetectorAccuracy: CIDetectorAccuracyHigh])
        let found = detector?.features(in: CIImage(cgImage: cg)) ?? []
        return found.compactMap { ($0 as? CIQRCodeFeature)?.messageString }.first { !$0.isEmpty }
    }
}

// ====================================================================== full screen scanner
/// Returns the text of the code through `done` (nil = closed). It never imports anything by itself.
final class QrScanViewController: UIViewController, AVCaptureMetadataOutputObjectsDelegate,
                                  UIImagePickerControllerDelegate, UINavigationControllerDelegate {
    var done: ((String?) -> Void)?
    var tr: [String: String] = [:]
    private func l(_ s: String) -> String { tr[s] ?? s }
    private let colorA: UIColor, colorB: UIColor
    private let session = AVCaptureSession()
    private let queue = DispatchQueue(label: "ajk.qr.camera")
    private let output = AVCaptureMetadataOutput()
    private var preview: AVCaptureVideoPreviewLayer?
    private var device: AVCaptureDevice?
    private var finished = false
    private var reading = false            // a picked picture is being decoded

    private lazy var frame = QrScanFrame(a: colorA, b: colorB)
    private let hint = UILabel()
    private let settingsButton = UIButton(type: .system)
    private var torchColumn = UIStackView()
    private let torchLabel = UILabel()

    init(a: UIColor, b: UIColor) {
        colorA = a
        colorB = b
        super.init(nibName: nil, bundle: nil)
    }

    required init?(coder: NSCoder) { fatalError("not used") }

    override var preferredStatusBarStyle: UIStatusBarStyle { .lightContent }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        build()
        NotificationCenter.default.addObserver(self, selector: #selector(backToFront), name: UIApplication.willEnterForegroundNotification, object: nil)
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized: startCamera()
        case .notDetermined:
            AVCaptureDevice.requestAccess(for: .video) { [weak self] ok in
                DispatchQueue.main.async {
                    if ok { self?.startCamera() } else { self?.noCamera("Camera permission is off.\nYou can still choose a QR image.", settings: true) }
                }
            }
        default: noCamera("Camera permission is off.\nYou can still choose a QR image.", settings: true)
        }
    }

    deinit { NotificationCenter.default.removeObserver(self) }

    // ------------------------------------------------------------------ screen
    private func build() {
        frame.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(frame)

        let close = UIButton(type: .system)
        close.setTitle("✕", for: .normal)
        close.titleLabel?.font = .systemFont(ofSize: 19)
        close.setTitleColor(.white, for: .normal)
        close.backgroundColor = UIColor.black.withAlphaComponent(0.45)
        close.layer.cornerRadius = 22
        close.accessibilityLabel = "Close"
        close.addTarget(self, action: #selector(closeTapped), for: .touchUpInside)

        let title = UILabel()
        title.text = l("Scan QR code")
        title.font = .boldSystemFont(ofSize: 18)
        title.textColor = .white

        hint.text = l("Put the QR code inside the square")
        hint.font = .systemFont(ofSize: 14)
        hint.textColor = .white
        hint.textAlignment = .center
        hint.numberOfLines = 0
        hint.shadowColor = .black

        settingsButton.setTitle(l("Open app settings"), for: .normal)
        settingsButton.titleLabel?.font = .boldSystemFont(ofSize: 14)
        settingsButton.setTitleColor(.white, for: .normal)
        settingsButton.backgroundColor = colorA
        settingsButton.layer.cornerRadius = 14
        settingsButton.isHidden = true
        settingsButton.addTarget(self, action: #selector(openSettings), for: .touchUpInside)

        let gallery = column("photo", UILabel(), "Choose image", #selector(chooseImage))
        torchColumn = column("bolt.fill", torchLabel, "Light", #selector(toggleTorch))
        torchColumn.isHidden = true
        let row = UIStackView(arrangedSubviews: [gallery, torchColumn])
        row.spacing = 24

        let bottom = UIStackView(arrangedSubviews: [hint, settingsButton, row])
        bottom.axis = .vertical
        bottom.alignment = .center
        bottom.spacing = 14
        bottom.setCustomSpacing(22, after: settingsButton)
        bottom.setCustomSpacing(22, after: hint)

        for v in [close, title, bottom] as [UIView] {
            v.translatesAutoresizingMaskIntoConstraints = false
            view.addSubview(v)
        }
        let safe = view.safeAreaLayoutGuide
        NSLayoutConstraint.activate([
            frame.topAnchor.constraint(equalTo: view.topAnchor), frame.bottomAnchor.constraint(equalTo: view.bottomAnchor),
            frame.leadingAnchor.constraint(equalTo: view.leadingAnchor), frame.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            close.leadingAnchor.constraint(equalTo: safe.leadingAnchor, constant: 16), close.topAnchor.constraint(equalTo: safe.topAnchor, constant: 12),
            close.widthAnchor.constraint(equalToConstant: 44), close.heightAnchor.constraint(equalToConstant: 44),
            title.leadingAnchor.constraint(equalTo: close.trailingAnchor, constant: 14), title.centerYAnchor.constraint(equalTo: close.centerYAnchor),
            bottom.leadingAnchor.constraint(equalTo: safe.leadingAnchor, constant: 24), bottom.trailingAnchor.constraint(equalTo: safe.trailingAnchor, constant: -24),
            bottom.bottomAnchor.constraint(equalTo: safe.bottomAnchor, constant: -28),
            settingsButton.widthAnchor.constraint(equalToConstant: 180), settingsButton.heightAnchor.constraint(equalToConstant: 40),
        ])
    }

    private func column(_ symbol: String, _ label: UILabel, _ text: String, _ action: Selector) -> UIStackView {
        let button = UIButton(type: .system)
        button.setImage(UIImage(systemName: symbol, withConfiguration: UIImage.SymbolConfiguration(pointSize: 24)), for: .normal)
        button.tintColor = .white
        button.backgroundColor = UIColor.white.withAlphaComponent(0.16)
        button.layer.cornerRadius = 32
        button.accessibilityLabel = text
        button.addTarget(self, action: action, for: .touchUpInside)
        label.text = l(text)
        label.font = .systemFont(ofSize: 12.5)
        label.textColor = .white
        let col = UIStackView(arrangedSubviews: [button, label])
        col.axis = .vertical
        col.alignment = .center
        col.spacing = 6
        button.widthAnchor.constraint(equalToConstant: 64).isActive = true
        button.heightAnchor.constraint(equalToConstant: 64).isActive = true
        col.widthAnchor.constraint(equalToConstant: 100).isActive = true
        return col
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        layoutPreview()
    }

    private func layoutPreview() {
        guard let preview = preview else { return }
        preview.frame = view.bounds
        if let c = preview.connection, c.isVideoOrientationSupported {       // iPad can be turned
            switch view.window?.windowScene?.interfaceOrientation ?? .portrait {
            case .landscapeLeft: c.videoOrientation = .landscapeLeft
            case .landscapeRight: c.videoOrientation = .landscapeRight
            case .portraitUpsideDown: c.videoOrientation = .portraitUpsideDown
            default: c.videoOrientation = .portrait
            }
        }
        // the camera looks only inside the drawn square
        frame.layoutIfNeeded()
        if session.isRunning { output.rectOfInterest = preview.metadataOutputRectConverted(fromLayerRect: frame.codeRect) }
    }

    // ------------------------------------------------------------------ camera
    private func startCamera() {
        guard let cam = AVCaptureDevice.default(for: .video), let input = try? AVCaptureDeviceInput(device: cam),
              session.canAddInput(input), session.canAddOutput(output) else {
            noCamera("The camera could not be opened.\nChoose a QR image instead.", settings: false)
            return
        }
        device = cam
        session.beginConfiguration()
        session.addInput(input)
        session.addOutput(output)
        output.setMetadataObjectsDelegate(self, queue: .main)
        if output.availableMetadataObjectTypes.contains(.qr) { output.metadataObjectTypes = [.qr] }
        session.commitConfiguration()

        let layer = AVCaptureVideoPreviewLayer(session: session)
        layer.videoGravity = .resizeAspectFill
        view.layer.insertSublayer(layer, at: 0)
        preview = layer
        torchColumn.isHidden = !cam.hasTorch
        frame.run(true)
        queue.async { [weak self] in
            self?.session.startRunning()
            DispatchQueue.main.async { self?.layoutPreview() }
        }
    }

    private func noCamera(_ message: String, settings: Bool) {
        hint.text = l(message)
        settingsButton.isHidden = !settings
        torchColumn.isHidden = true
        frame.run(false)
    }

    func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject], from connection: AVCaptureConnection) {
        if reading || presentedViewController != nil { return }
        if let text = objects.compactMap({ ($0 as? AVMetadataMachineReadableCodeObject)?.stringValue }).first(where: { !$0.isEmpty }) {
            deliver(text)
        }
    }

    override func viewDidDisappear(_ animated: Bool) {
        super.viewDidDisappear(animated)
        if presentedViewController == nil { stopCamera() }
    }

    private func stopCamera() {
        queue.async { [session] in if session.isRunning { session.stopRunning() } }
    }

    // ------------------------------------------------------------------ actions
    @objc private func closeTapped() { finish(nil) }

    @objc private func openSettings() {
        if let url = URL(string: UIApplication.openSettingsURLString) { UIApplication.shared.open(url) }
    }

    @objc private func backToFront() {
        setTorch(false)
        if preview != nil { frame.run(true) }
    }

    @objc private func toggleTorch() { setTorch(!(device?.torchMode == .on)) }

    private func setTorch(_ on: Bool) {
        guard let d = device, d.hasTorch, (try? d.lockForConfiguration()) != nil else { return }
        d.torchMode = on && d.isTorchAvailable ? .on : .off
        torchLabel.text = l(d.torchMode == .on ? "Light on" : "Light")
        d.unlockForConfiguration()
    }

    @objc private func chooseImage() {
        if reading { return }
        if #available(iOS 14.0, *) {
            var config = PHPickerConfiguration()      // needs no photo permission
            config.filter = .images
            config.selectionLimit = 1
            let picker = PHPickerViewController(configuration: config)
            picker.delegate = self
            present(picker, animated: true)
        } else {                                      // iOS 13: the classic picker
            let picker = UIImagePickerController()
            picker.sourceType = .photoLibrary
            picker.mediaTypes = ["public.image"]
            picker.delegate = self
            present(picker, animated: true)
        }
    }

    /// Shared by both pickers: decodes the chosen picture off the main thread.
    fileprivate func readPicked(_ image: UIImage?) {
        guard let img = image else { imageRead(nil); return }
        hint.text = l("Reading image…")
        DispatchQueue.global(qos: .userInitiated).async {
            let text = QrImage.decode(img)
            DispatchQueue.main.async { self.imageRead(text) }
        }
    }

    func imagePickerController(_ picker: UIImagePickerController, didFinishPickingMediaWithInfo info: [UIImagePickerController.InfoKey: Any]) {
        let img = info[.originalImage] as? UIImage
        reading = true
        picker.dismiss(animated: true) { [weak self] in self?.readPicked(img) }
    }

    func imagePickerControllerDidCancel(_ picker: UIImagePickerController) { picker.dismiss(animated: true) }

    @available(iOS 14.0, *)
    fileprivate func pickerFinished(_ picker: PHPickerViewController, _ results: [PHPickerResult]) {
        let provider = results.first?.itemProvider
        if provider != nil { reading = true }
        picker.dismiss(animated: true) { [weak self] in
            guard let self = self, let provider = provider else { return }
            guard provider.canLoadObject(ofClass: UIImage.self) else { self.imageRead(nil); return }
            self.hint.text = self.l("Reading image…")
            provider.loadObject(ofClass: UIImage.self) { object, _ in
                DispatchQueue.main.async { self.readPicked(object as? UIImage) }
            }
        }
    }

    private func imageRead(_ text: String?) {
        reading = false
        if let t = text { deliver(t) } else { hint.text = l("No QR code found in that image") }
    }

    private func deliver(_ text: String) {
        if finished { return }
        UINotificationFeedbackGenerator().notificationOccurred(.success)
        finish(text)
    }

    private func finish(_ text: String?) {
        if finished { return }
        finished = true
        setTorch(false)
        stopCamera()
        let callback = done
        done = nil
        dismiss(animated: true) { callback?(text) }
    }
}

/// Dark surround with a rounded square window, theme coloured corners and a moving scan line.
final class QrScanFrame: UIView {
    private let shade = CAShapeLayer()
    private let corners = CAShapeLayer()
    private let line = CAGradientLayer()
    private var on = false
    /// The square the code has to be in.
    private(set) var codeRect = CGRect.zero

    init(a: UIColor, b: UIColor) {
        super.init(frame: .zero)
        isUserInteractionEnabled = false
        shade.fillColor = UIColor.black.withAlphaComponent(0.6).cgColor
        shade.fillRule = .evenOdd
        corners.fillColor = UIColor.clear.cgColor
        corners.strokeColor = a.cgColor
        corners.lineWidth = 5
        corners.lineCap = .round
        line.colors = [UIColor.clear.cgColor, b.cgColor, UIColor.clear.cgColor]
        line.startPoint = CGPoint(x: 0, y: 0.5)
        line.endPoint = CGPoint(x: 1, y: 0.5)
        line.isHidden = true
        layer.addSublayer(shade)
        layer.addSublayer(corners)
        layer.addSublayer(line)
    }

    required init?(coder: NSCoder) { fatalError("not used") }

    func run(_ value: Bool) {
        on = value
        animate()
    }

    override func layoutSubviews() {
        super.layoutSubviews()
        let s = min(bounds.width * 0.72, bounds.height * 0.5, 300)
        let box = CGRect(x: (bounds.width - s) / 2, y: (bounds.height - s) / 2, width: s, height: s)
        let changed = box != codeRect
        codeRect = box
        let r: CGFloat = 24, len: CGFloat = 34

        let dim = UIBezierPath(rect: bounds)
        dim.append(UIBezierPath(roundedRect: box, cornerRadius: r))
        shade.path = dim.cgPath

        let p = UIBezierPath()
        func corner(_ from: CGPoint, _ at: CGPoint, _ to: CGPoint, _ center: CGPoint, _ start: CGFloat) {
            p.move(to: from)
            p.addLine(to: at)
            p.addArc(withCenter: center, radius: r, startAngle: start, endAngle: start + .pi / 2, clockwise: true)
            p.addLine(to: to)
        }
        let l = box.minX, t = box.minY, rt = box.maxX, bt = box.maxY
        corner(CGPoint(x: l, y: t + len), CGPoint(x: l, y: t + r), CGPoint(x: l + len, y: t), CGPoint(x: l + r, y: t + r), .pi)
        corner(CGPoint(x: rt - len, y: t), CGPoint(x: rt - r, y: t), CGPoint(x: rt, y: t + len), CGPoint(x: rt - r, y: t + r), .pi * 1.5)
        corner(CGPoint(x: rt, y: bt - len), CGPoint(x: rt, y: bt - r), CGPoint(x: rt - len, y: bt), CGPoint(x: rt - r, y: bt - r), 0)
        corner(CGPoint(x: l + len, y: bt), CGPoint(x: l + r, y: bt), CGPoint(x: l, y: bt - len), CGPoint(x: l + r, y: bt - r), .pi / 2)
        corners.path = p.cgPath
        if changed { animate() }
    }

    private func animate() {
        line.removeAllAnimations()
        line.isHidden = !on || codeRect.width <= 0
        if line.isHidden { return }
        let pad: CGFloat = 16
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        line.frame = CGRect(x: codeRect.minX + pad, y: codeRect.minY + pad, width: codeRect.width - pad * 2, height: 3)
        CATransaction.commit()
        let move = CABasicAnimation(keyPath: "position.y")
        move.fromValue = codeRect.minY + pad
        move.toValue = codeRect.maxY - pad
        move.duration = 1.8
        move.autoreverses = true
        move.repeatCount = .infinity
        move.isRemovedOnCompletion = false
        line.add(move, forKey: "scan")
    }
}

/// PHPicker exists from iOS 14 on; iOS 13 uses UIImagePickerController (see chooseImage).
@available(iOS 14.0, *)
extension QrScanViewController: PHPickerViewControllerDelegate {
    func picker(_ picker: PHPickerViewController, didFinishPicking results: [PHPickerResult]) { pickerFinished(picker, results) }
}


/// Wallpaper (Theme > Wallpaper, like the Android app): the user's own picture behind the app. Picked with the photo
/// picker (no photo permission on iOS 14+), turned upright, scaled to the screen and kept as a JPEG in Application
/// Support, so the original can be deleted from Photos.
final class WallpaperPicker: NSObject, UIImagePickerControllerDelegate, UINavigationControllerDelegate {
    static let shared = WallpaperPicker()
    private var pending: FlutterResult?

    static var file: URL {
        let dir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir.appendingPathComponent("wallpaper.jpg")
    }

    static func load() -> Data? { try? Data(contentsOf: file) }
    static func clear() { try? FileManager.default.removeItem(at: file) }

    func pick(from top: UIViewController, _ result: @escaping FlutterResult) {
        guard pending == nil else { result(nil); return }
        pending = result
        if #available(iOS 14.0, *) {
            var config = PHPickerConfiguration()
            config.filter = .images
            config.selectionLimit = 1
            let picker = PHPickerViewController(configuration: config)
            picker.delegate = self
            top.present(picker, animated: true)
        } else {
            let picker = UIImagePickerController()
            picker.sourceType = .photoLibrary
            picker.mediaTypes = ["public.image"]
            picker.delegate = self
            top.present(picker, animated: true)
        }
    }

    fileprivate func finish(_ image: UIImage?) {
        guard let r = pending else { return }
        pending = nil
        guard let img = image else { r(nil); return }
        DispatchQueue.global(qos: .userInitiated).async {
            let data = WallpaperPicker.prepare(img)
            if let d = data { try? d.write(to: WallpaperPicker.file, options: .atomic) }
            DispatchQueue.main.async { r(data.map { FlutterStandardTypedData(bytes: $0) }) }
        }
    }

    /// Upright (draw() applies the photo's orientation), longest side at most the screen's pixels (max 2000), JPEG.
    static func prepare(_ img: UIImage) -> Data? {
        let screen = UIScreen.main.bounds.size
        let target = min(max(screen.width, screen.height) * UIScreen.main.scale, 2000)
        let s = img.size
        guard s.width > 0, s.height > 0 else { return nil }
        let k = min(1, target / max(s.width, s.height))
        let size = CGSize(width: max(1, floor(s.width * k)), height: max(1, floor(s.height * k)))
        let fmt = UIGraphicsImageRendererFormat.default()
        fmt.scale = 1
        fmt.opaque = true
        let out = UIGraphicsImageRenderer(size: size, format: fmt).image { _ in img.draw(in: CGRect(origin: .zero, size: size)) }
        return out.jpegData(compressionQuality: 0.88)
    }

    func imagePickerController(_ picker: UIImagePickerController, didFinishPickingMediaWithInfo info: [UIImagePickerController.InfoKey: Any]) {
        let img = info[.originalImage] as? UIImage
        picker.dismiss(animated: true) { [weak self] in self?.finish(img) }
    }

    func imagePickerControllerDidCancel(_ picker: UIImagePickerController) {
        picker.dismiss(animated: true) { [weak self] in self?.finish(nil) }
    }
}

@available(iOS 14.0, *)
extension WallpaperPicker: PHPickerViewControllerDelegate {
    func picker(_ picker: PHPickerViewController, didFinishPicking results: [PHPickerResult]) {
        let provider = results.first?.itemProvider
        picker.dismiss(animated: true) { [weak self] in
            guard let self = self else { return }
            guard let p = provider, p.canLoadObject(ofClass: UIImage.self) else { self.finish(nil); return }
            p.loadObject(ofClass: UIImage.self) { object, _ in
                DispatchQueue.main.async { self.finish(object as? UIImage) }
            }
        }
    }
}

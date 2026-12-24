@preconcurrency import AVFoundation
import SwiftUI

struct QRScannerView: View {
    let onScanned: (String) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var cameraReady = false

    var body: some View {
        NavigationStack {
            ZStack {
                QRCameraRepresentable(
                    onCode: { code in
                        onScanned(code)
                        dismiss()
                    },
                    onCameraReady: {
                        cameraReady = true
                    }
                )
                .ignoresSafeArea()

                if cameraReady {
                    RoundedRectangle(cornerRadius: 18, style: .continuous)
                        .stroke(.white.opacity(0.9), lineWidth: 2)
                        .frame(width: 240, height: 240)
                        .allowsHitTesting(false)
                }
            }
            .navigationTitle("Scan Pairing QR")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
            }
        }
    }
}

private struct QRCameraRepresentable: UIViewControllerRepresentable {
    let onCode: @MainActor (String) -> Void
    let onCameraReady: @MainActor () -> Void

    func makeUIViewController(context: Context) -> ScannerVC {
        let vc = ScannerVC()
        vc.onCode = onCode
        vc.onCameraReady = onCameraReady
        return vc
    }

    func updateUIViewController(_ uiViewController: ScannerVC, context: Context) {}

    final class ScannerVC: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
        var onCode: (@MainActor (String) -> Void)?
        var onCameraReady: (@MainActor () -> Void)?
        private let session = AVCaptureSession()
        private let sessionQueue = DispatchQueue(label: "com.glassgate.companion.qrscanner")
        private var previewLayer: AVCaptureVideoPreviewLayer?
        private var didEmit = false

        override func viewDidLoad() {
            super.viewDidLoad()
            view.backgroundColor = .black

            switch AVCaptureDevice.authorizationStatus(for: .video) {
            case .authorized:
                configureCaptureSession()
            case .notDetermined:
                AVCaptureDevice.requestAccess(for: .video) { [weak self] granted in
                    Task { @MainActor in
                        guard let self else { return }
                        if granted {
                            self.configureCaptureSession()
                        } else {
                            self.showUnavailableMessage(
                                "Camera access is off.\nEnable Camera in iOS Settings or paste the pairing link manually instead.",
                                showSettingsButton: true
                            )
                        }
                    }
                }
            case .denied, .restricted:
                showUnavailableMessage(
                    "Camera access is off.\nEnable Camera in iOS Settings or paste the pairing link manually instead.",
                    showSettingsButton: true
                )
            @unknown default:
                showUnavailableMessage()
            }
        }

        private func configureCaptureSession() {
            guard let device = AVCaptureDevice.default(for: .video),
                  let input = try? AVCaptureDeviceInput(device: device),
                  session.canAddInput(input) else {
                showUnavailableMessage()
                return
            }
            session.addInput(input)

            let output = AVCaptureMetadataOutput()
            guard session.canAddOutput(output) else {
                showUnavailableMessage()
                return
            }
            session.addOutput(output)
            output.setMetadataObjectsDelegate(self, queue: DispatchQueue.main)
            output.metadataObjectTypes = [.qr]

            let preview = AVCaptureVideoPreviewLayer(session: session)
            preview.frame = view.bounds
            preview.videoGravity = .resizeAspectFill
            view.layer.addSublayer(preview)
            previewLayer = preview
            onCameraReady?()

            let capSession = session
            sessionQueue.async {
                capSession.startRunning()
            }
        }

        override func viewDidLayoutSubviews() {
            super.viewDidLayoutSubviews()
            previewLayer?.frame = view.bounds
        }

        override func viewWillDisappear(_ animated: Bool) {
            super.viewWillDisappear(animated)
            let capSession = session
            sessionQueue.async {
                if capSession.isRunning {
                    capSession.stopRunning()
                }
            }
        }

        private func showUnavailableMessage(
            _ message: String = "Camera unavailable.\nPaste the pairing link manually instead.",
            showSettingsButton: Bool = false
        ) {
            let stack = UIStackView()
            stack.axis = .vertical
            stack.alignment = .center
            stack.spacing = 14
            stack.translatesAutoresizingMaskIntoConstraints = false

            let label = UILabel()
            label.text = message
            label.numberOfLines = 0
            label.textAlignment = .center
            label.textColor = .secondaryLabel
            label.font = .preferredFont(forTextStyle: .subheadline)
            stack.addArrangedSubview(label)

            if showSettingsButton {
                var cfg = UIButton.Configuration.tinted()
                cfg.title = "Open iOS Settings"
                let button = UIButton(configuration: cfg, primaryAction: UIAction { _ in
                    if let url = URL(string: UIApplication.openSettingsURLString) {
                        UIApplication.shared.open(url)
                    }
                })
                stack.addArrangedSubview(button)
            }

            view.addSubview(stack)
            NSLayoutConstraint.activate([
                stack.centerXAnchor.constraint(equalTo: view.centerXAnchor),
                stack.centerYAnchor.constraint(equalTo: view.centerYAnchor),
                stack.leadingAnchor.constraint(greaterThanOrEqualTo: view.leadingAnchor, constant: 24),
                stack.trailingAnchor.constraint(lessThanOrEqualTo: view.trailingAnchor, constant: -24)
            ])
        }

        nonisolated func metadataOutput(
            _ output: AVCaptureMetadataOutput,
            didOutput metadataObjects: [AVMetadataObject],
            from connection: AVCaptureConnection
        ) {
            guard let obj = metadataObjects.first as? AVMetadataMachineReadableCodeObject,
                  let val = obj.stringValue else {
                return
            }
            Task { @MainActor [weak self] in
                guard let self, !self.didEmit else { return }
                self.didEmit = true
                let capSession = self.session
                self.sessionQueue.async {
                    capSession.stopRunning()
                }
                self.onCode?(val)
            }
        }
    }
}

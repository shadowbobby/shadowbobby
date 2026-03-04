import SwiftUI
import PhotosUI

// MARK: - Main scanner view

struct ReceiptScannerView: View {
    @StateObject private var vm = ReceiptScannerViewModel()
    @State private var photoItem: PhotosPickerItem?
    @State private var showCamera = false

    var body: some View {
        NavigationStack {
            VStack(spacing: 24) {
                if let image = vm.selectedImage {
                    Image(uiImage: image)
                        .resizable()
                        .scaledToFit()
                        .frame(maxHeight: 300)
                        .cornerRadius(12)
                        .padding(.horizontal)
                } else {
                    placeholderBox
                }

                actionButtons

                if vm.isProcessing {
                    ProgressView("Scanning receipt...")
                }

                if let error = vm.errorMessage {
                    Text(error)
                        .foregroundStyle(.red)
                        .font(.caption)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal)
                }
            }
            .padding(.top)
            .navigationTitle("Receipt Scanner")
            .navigationDestination(item: $vm.receipt) { receipt in
                ReceiptResultView(receipt: receipt)
            }
            .photosPicker(
                isPresented: $vm.showPhotoPicker,
                selection: $photoItem,
                matching: .images
            )
            .onChange(of: photoItem) { _, newItem in
                Task { await vm.loadPhoto(newItem) }
            }
            .fullScreenCover(isPresented: $showCamera) {
                CameraPicker { image in
                    vm.selectedImage = image
                    showCamera = false
                    Task { await vm.scanCurrentImage() }
                }
                .ignoresSafeArea()
            }
        }
    }

    private var placeholderBox: some View {
        RoundedRectangle(cornerRadius: 12)
            .fill(Color(.secondarySystemBackground))
            .frame(height: 220)
            .overlay {
                VStack(spacing: 8) {
                    Image(systemName: "doc.text.viewfinder")
                        .font(.system(size: 48))
                        .foregroundStyle(.secondary)
                    Text("No receipt selected")
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.horizontal)
    }

    private var actionButtons: some View {
        HStack(spacing: 16) {
            Button {
                vm.showPhotoPicker = true
            } label: {
                Label("Photo Library", systemImage: "photo.on.rectangle")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.bordered)

            Button {
                showCamera = true
            } label: {
                Label("Camera", systemImage: "camera")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.bordered)
        }
        .padding(.horizontal)

        if vm.selectedImage != nil && !vm.isProcessing {
            Button {
                Task { await vm.scanCurrentImage() }
            } label: {
                Label("Scan Receipt", systemImage: "text.viewfinder")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .padding(.horizontal)
        }
    }
}

// MARK: - ViewModel

@MainActor
final class ReceiptScannerViewModel: ObservableObject {
    @Published var selectedImage: UIImage?
    @Published var isProcessing = false
    @Published var errorMessage: String?
    @Published var receipt: Receipt?
    @Published var showPhotoPicker = false

    private let ocr = ReceiptOCRService()
    private let parser = ReceiptParser()

    func loadPhoto(_ item: PhotosPickerItem?) async {
        guard let item else { return }
        errorMessage = nil
        if let data = try? await item.loadTransferable(type: Data.self),
           let image = UIImage(data: data) {
            selectedImage = image
            await scanCurrentImage()
        }
    }

    func scanCurrentImage() async {
        guard let image = selectedImage else { return }
        isProcessing = true
        errorMessage = nil
        defer { isProcessing = false }

        do {
            let lines = try await ocr.recognizeText(in: image)
            receipt = parser.parse(lines: lines)
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}

// MARK: - Camera picker wrapper

struct CameraPicker: UIViewControllerRepresentable {
    var onCapture: (UIImage) -> Void

    func makeCoordinator() -> Coordinator { Coordinator(onCapture: onCapture) }

    func makeUIViewController(context: Context) -> UIImagePickerController {
        let picker = UIImagePickerController()
        picker.sourceType = .camera
        picker.delegate = context.coordinator
        return picker
    }

    func updateUIViewController(_ vc: UIImagePickerController, context: Context) {}

    final class Coordinator: NSObject, UINavigationControllerDelegate, UIImagePickerControllerDelegate {
        let onCapture: (UIImage) -> Void
        init(onCapture: @escaping (UIImage) -> Void) { self.onCapture = onCapture }

        func imagePickerController(_ picker: UIImagePickerController,
                                   didFinishPickingMediaWithInfo info: [UIImagePickerController.InfoKey: Any]) {
            if let img = info[.editedImage] as? UIImage ?? info[.originalImage] as? UIImage {
                onCapture(img)
            }
        }
    }
}

import SwiftUI

struct ReceiptResultView: View {
    let receipt: Receipt
    @State private var showRawText = false

    private let currency = Locale.current.currency?.identifier ?? "USD"

    var body: some View {
        List {
            headerSection
            itemsSection
            summarySection
            rawTextSection
        }
        .navigationTitle("Receipt")
        .navigationBarTitleDisplayMode(.inline)
    }

    // MARK: - Sections

    @ViewBuilder
    private var headerSection: some View {
        if receipt.merchant != nil || receipt.date != nil {
            Section("Merchant") {
                if let merchant = receipt.merchant {
                    LabeledContent("Name", value: merchant)
                }
                if let date = receipt.date {
                    LabeledContent("Date", value: date)
                }
            }
        }
    }

    private var itemsSection: some View {
        Section {
            if receipt.items.isEmpty {
                Text("No line items detected")
                    .foregroundStyle(.secondary)
                    .italic()
            } else {
                ForEach(receipt.items) { item in
                    HStack {
                        Text(item.name)
                            .lineLimit(2)
                        Spacer()
                        Text(item.price, format: .currency(code: currency))
                            .monospacedDigit()
                            .foregroundStyle(.primary)
                    }
                }
            }
        } header: {
            Text("Items (\(receipt.items.count))")
        }
    }

    private var summarySection: some View {
        Section("Summary") {
            if let subtotal = receipt.subtotal {
                summaryRow("Subtotal", value: subtotal, color: .primary)
            } else if !receipt.items.isEmpty {
                summaryRow("Subtotal (computed)", value: receipt.computedSubtotal, color: .secondary)
            }

            if let discount = receipt.discount {
                summaryRow("Discount", value: -discount, color: .green)
            }

            if let tax = receipt.tax {
                summaryRow("Tax", value: tax, color: .primary)
            }

            if let tip = receipt.tip {
                summaryRow("Tip / Gratuity", value: tip, color: .primary)
            }

            if let total = receipt.total {
                Divider()
                summaryRow("Total", value: total, color: .primary)
                    .bold()
            }

            if receipt.subtotal == nil && receipt.tax == nil && receipt.tip == nil && receipt.total == nil {
                Text("No summary data detected")
                    .foregroundStyle(.secondary)
                    .italic()
            }
        }
    }

    private var rawTextSection: some View {
        Section {
            DisclosureGroup("Show raw OCR text", isExpanded: $showRawText) {
                Text(receipt.rawText)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
            }
        }
    }

    // MARK: - Helpers

    private func summaryRow(_ label: String, value: Double, color: Color) -> some View {
        HStack {
            Text(label)
            Spacer()
            Text(value, format: .currency(code: currency))
                .monospacedDigit()
                .foregroundStyle(color)
        }
    }
}

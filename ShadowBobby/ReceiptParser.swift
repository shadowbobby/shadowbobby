import Foundation

final class ReceiptParser {

    // MARK: - Patterns

    private static let pricePattern = #"[\$£€]?\s*(\d{1,6}[.,]\d{2})"#
    private static let priceRegex = try! NSRegularExpression(pattern: pricePattern)

    private static let summaryKeywords: [(key: String, variants: [String])] = [
        ("subtotal",  ["subtotal", "sub total", "sub-total", "merchandise"]),
        ("tax",       ["tax", "sales tax", "hst", "gst", "vat", "state tax", "local tax"]),
        ("tip",       ["tip", "gratuity", "service charge", "service fee"]),
        ("discount",  ["discount", "savings", "coupon", "promo"]),
        ("total",     ["total", "amount due", "grand total", "balance due", "total due", "amount tendered", "total amount"]),
    ]

    // Date pattern: 01/23/2024, 2024-01-23, Jan 23 2024, etc.
    private static let datePattern = #"\b(\d{1,2}[\/\-\.]\d{1,2}[\/\-\.]\d{2,4}|\d{4}[\/\-\.]\d{1,2}[\/\-\.]\d{1,2}|(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?\s+\d{1,2},?\s+\d{4})\b"#
    private static let dateRegex = try! NSRegularExpression(pattern: datePattern, options: .caseInsensitive)

    // MARK: - Public

    func parse(lines: [String]) -> Receipt {
        let rawText = lines.joined(separator: "\n")
        let merchant = extractMerchant(from: lines)
        let date = extractDate(from: rawText)
        var summary: [String: Double] = [:]
        var items: [ReceiptItem] = []

        for line in lines {
            let lowered = line.lowercased().trimmingCharacters(in: .whitespaces)
            if let key = matchSummaryKey(lowered) {
                if let price = extractLastPrice(from: line) {
                    // Keep highest-value total candidate (avoids partial lines overwriting)
                    if let existing = summary[key], key == "total" {
                        summary[key] = max(existing, price)
                    } else {
                        summary[key] = price
                    }
                }
            } else if let item = extractItem(from: line) {
                items.append(item)
            }
        }

        return Receipt(
            merchant: merchant,
            date: date,
            items: items,
            subtotal: summary["subtotal"],
            tax: summary["tax"],
            tip: summary["tip"],
            discount: summary["discount"],
            total: summary["total"],
            rawText: rawText
        )
    }

    // MARK: - Private helpers

    private func extractMerchant(from lines: [String]) -> String? {
        // Heuristic: first non-empty, non-numeric line that isn't a known header noise word
        let noise = ["receipt", "guest copy", "customer copy", "order", "invoice", "welcome", "thank you", "thanks"]
        for line in lines.prefix(6) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard !trimmed.isEmpty else { continue }
            let lower = trimmed.lowercased()
            guard !noise.contains(where: { lower.contains($0) }) else { continue }
            // Skip lines that are purely numeric / date-like
            guard trimmed.first?.isLetter == true else { continue }
            return trimmed
        }
        return nil
    }

    private func extractDate(from text: String) -> String? {
        let range = NSRange(text.startIndex..., in: text)
        if let match = Self.dateRegex.firstMatch(in: text, range: range),
           let swiftRange = Range(match.range, in: text) {
            return String(text[swiftRange])
        }
        return nil
    }

    private func matchSummaryKey(_ lowered: String) -> String? {
        for entry in Self.summaryKeywords {
            for variant in entry.variants where lowered.contains(variant) {
                return entry.key
            }
        }
        return nil
    }

    /// Extracts the last price-looking value on a line (most receipts put price at end).
    private func extractLastPrice(from line: String) -> Double? {
        let range = NSRange(line.startIndex..., in: line)
        let matches = Self.priceRegex.matches(in: line, range: range)
        guard let last = matches.last,
              let groupRange = Range(last.range(at: 1), in: line) else { return nil }
        return parsePrice(String(line[groupRange]))
    }

    /// Tries to extract a line-item: "DESCRIPTION ... PRICE"
    private func extractItem(from line: String) -> ReceiptItem? {
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty else { return nil }

        // Must contain at least one price
        guard let price = extractLastPrice(from: trimmed), price > 0 else { return nil }

        // Remove the price and trailing whitespace to get the name
        let range = NSRange(trimmed.startIndex..., in: trimmed)
        let matches = Self.priceRegex.matches(in: trimmed, range: range)
        guard let lastMatch = matches.last,
              let matchRange = Range(lastMatch.range, in: trimmed) else { return nil }

        var name = String(trimmed[trimmed.startIndex..<matchRange.lowerBound])
            .trimmingCharacters(in: .init(charactersIn: " \t$-:*"))
        guard !name.isEmpty, name.count >= 2 else { return nil }

        // Filter out lines that are just noise (qty digits, barcodes, etc.)
        let letterCount = name.filter { $0.isLetter }.count
        guard letterCount >= 2 else { return nil }

        // Remove quantity prefix like "2 x " or "2x"
        name = name.replacingOccurrences(of: #"^\d+\s*[xX]\s*"#, with: "", options: .regularExpression)

        return ReceiptItem(name: name, price: price)
    }

    private func parsePrice(_ string: String) -> Double? {
        let normalized = string.replacingOccurrences(of: ",", with: ".")
        return Double(normalized)
    }
}

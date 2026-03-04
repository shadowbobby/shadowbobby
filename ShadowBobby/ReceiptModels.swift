import Foundation

struct ReceiptItem: Identifiable {
    let id = UUID()
    var name: String
    var price: Double
}

struct Receipt: Identifiable {
    let id = UUID()
    var merchant: String?
    var date: String?
    var items: [ReceiptItem]
    var subtotal: Double?
    var tax: Double?
    var tip: Double?
    var discount: Double?
    var total: Double?
    var rawText: String

    var computedSubtotal: Double {
        items.reduce(0) { $0 + $1.price }
    }
}

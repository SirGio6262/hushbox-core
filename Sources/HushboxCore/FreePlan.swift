/// What the free plan allows. Export is never limited.
public enum FreePlan {
    public static let itemLimit = 100

    /// How many of `adding` new items may be imported now.
    public static func allowed(current: Int, adding: Int, isPro: Bool) -> Int {
        guard adding > 0 else { return 0 }
        if isPro { return adding }
        return max(0, min(adding, itemLimit - current))
    }

    public static func remaining(current: Int, isPro: Bool) -> Int? {
        isPro ? nil : max(0, itemLimit - current)
    }
}

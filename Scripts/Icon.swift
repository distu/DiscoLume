import AppKit

// Render the original disk-map icon using the system graphics stack.
let size = 1024
let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: size, pixelsHigh: size,
                           bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                           colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
let context = NSGraphicsContext(bitmapImageRep: rep)!
NSGraphicsContext.saveGraphicsState()
NSGraphicsContext.current = context
func tile(_ x: Int, _ y: Int, _ width: Int, _ height: Int, _ hex: UInt32, _ radius: CGFloat) {
    let color = NSColor(srgbRed: CGFloat((hex >> 16) & 255)/255, green: CGFloat((hex >> 8) & 255)/255,
                        blue: CGFloat(hex & 255)/255, alpha: 1)
    color.setFill()
    NSBezierPath(roundedRect: NSRect(x: x, y: y, width: width, height: height),
                 xRadius: radius, yRadius: radius).fill()
}
tile(82, 68, 860, 860, 0x242d34, 190)
tile(158, 157, 374, 684, 0xdb7047, 64)
tile(553, 503, 310, 338, 0xf2b16c, 58)
tile(553, 157, 142, 325, 0x839e8c, 46)
tile(715, 157, 148, 325, 0xafc5ae, 46)
NSGraphicsContext.restoreGraphicsState()
try rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: CommandLine.arguments[1]))

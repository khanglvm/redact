#import <Foundation/Foundation.h>
#import <Vision/Vision.h>
#import <ImageIO/ImageIO.h>
#include <stdlib.h>
#include <string.h>

char* redact_vision_ocr_file(const char* path_cstr) {
    if (path_cstr == NULL) return NULL;
    @autoreleasepool {
        NSString *path = [NSString stringWithUTF8String:path_cstr];
        if (!path) return NULL;
        NSURL *url = [NSURL fileURLWithPath:path];
        CGImageSourceRef src = CGImageSourceCreateWithURL((__bridge CFURLRef)url, NULL);
        if (!src) return NULL;
        CGImageRef img = CGImageSourceCreateImageAtIndex(src, 0, NULL);
        CFRelease(src);
        if (!img) return NULL;

        NSMutableArray<NSString *> *lines = [NSMutableArray array];
        VNRecognizeTextRequest *req = [[VNRecognizeTextRequest alloc] initWithCompletionHandler:^(VNRequest *request, NSError *error) {
            if (error != nil) return;
            for (VNRecognizedTextObservation *obs in request.results) {
                VNRecognizedText *top = [[obs topCandidates:1] firstObject];
                if (top && top.string.length > 0) {
                    [lines addObject:top.string];
                }
            }
        }];
        req.recognitionLevel = VNRequestTextRecognitionLevelAccurate;
        req.usesLanguageCorrection = YES;
        if (@available(macOS 13.0, *)) {
            req.automaticallyDetectsLanguage = YES;
        } else {
            req.recognitionLanguages = @[@"en-US", @"vi-VN", @"ja-JP"];
        }

        VNImageRequestHandler *handler = [[VNImageRequestHandler alloc] initWithCGImage:img options:@{}];
        NSError *err = nil;
        BOOL ok = [handler performRequests:@[req] error:&err];
        if (!ok) {
            // Virtualized / headless macOS runners without Metal fall back to CPU execution.
            [lines removeAllObjects];
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
            req.usesCPUOnly = YES;
#pragma clang diagnostic pop
            err = nil;
            ok = [handler performRequests:@[req] error:&err];
        }
        CGImageRelease(img);
        if (!ok || lines.count == 0) {
            return strdup("");
        }
        NSString *joined = [lines componentsJoinedByString:@"\n"];
        const char *utf8 = [joined UTF8String];
        return utf8 ? strdup(utf8) : strdup("");
    }
}

void redact_vision_free(char* ptr) {
    if (ptr != NULL) free(ptr);
}

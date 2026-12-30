//
//  UatGpuProbe.h — research-only IOKit GPU queue/resource churn helper.
//

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Runs a bounded IOKit IOGPUDeviceUserClient queue/resource create/delete loop.
/// Selector numbers verified against the 24A446 IOGPUFamily selector table:
///   6 = s_new_command_queue, 7 = s_delete_command_queue,
///   8 = s_new_resource,      9 = s_delete_resource.
/// Returns a human-readable report. Must be called from a background thread.
FOUNDATION_EXPORT NSString * _Nullable uat_gpu_probe_run(double seconds);

NS_ASSUME_NONNULL_END

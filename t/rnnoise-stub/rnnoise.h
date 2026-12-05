// Stand-in for RNNoise's header so the plugin's resampler can be tested without the library.
typedef struct DenoiseState DenoiseState;
typedef struct RNNModel RNNModel;
DenoiseState *rnnoise_create(RNNModel *model);
void rnnoise_destroy(DenoiseState *st);
float rnnoise_process_frame(DenoiseState *st, float *out, const float *in);

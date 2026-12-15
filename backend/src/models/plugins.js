/** Shared toJSON: id instead of _id, no __v. Fields with select:false are never loaded by default. */
export function applyToJSON(schema) {
  schema.set('toJSON', {
    virtuals: true,
    versionKey: false,
    transform: (_doc, ret) => {
      ret.id = String(ret._id);
      delete ret._id;
      return ret;
    }
  });
}

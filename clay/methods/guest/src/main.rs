use risc0_zkvm::guest::env;
use clay_logic::ClayWitness;
use clay_logic::LogicCircuit;

fn main() {
    let witness: ClayWitness = env::read();
    let instance = witness.constrain().unwrap();

    // write public output to the journal
    env::commit(&instance);
}
